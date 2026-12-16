/*
 * zenstier-ip-policy: binds broker usernames to the source addresses they may
 * connect from, for Mosquitto 2.1 (plugin API v5).
 *
 * Load it BEFORE the dynamic-security plugin. Basic-auth callbacks run in
 * load order and the first non-ignore answer wins, so:
 *
 *   - a username with a policy, connecting from an address outside it, gets
 *     MOSQ_ERR_AUTH here and never reaches dynsec (no CONNACK success, no
 *     session, no window);
 *   - everything else gets MOSQ_ERR_PLUGIN_IGNORE, "as if this plugin did not
 *     exist", and dynsec decides as before. This plugin never ADMITS anyone.
 *
 * Policies arrive over $CONTROL/zenstier-ip-policy/v1 (the same mechanism as
 * dynsec, so no shared filesystem between the server and the broker) and are
 * persisted to a JSON file on the broker's data volume. Changing a policy
 * kicks live sessions it no longer admits, on the next broker tick.
 *
 * Every successful connection, refusal and kick is published to
 * $SYS/broker/zenstier/connections with the broker-observed address. Clients
 * cannot publish under $SYS, so these events cannot be forged by a device.
 *
 * Fail-safe rules:
 *   - usernames in `exempt_usernames` (the backend identities) are never
 *     restricted, and a policy for them is refused;
 *   - a username with a policy and no usable address is refused;
 *   - a stored entry whose ranges no longer parse admits nobody, rather than
 *     everybody;
 *   - an unreadable state file is moved aside and the plugin starts empty
 *     (unrestricted) and reports it in getStatus; the server reconciles the
 *     full set from its database as soon as it reconnects;
 *   - if the plugins are loaded in the wrong order, dynsec admits first and
 *     this plugin never sees the auth: the CONNECT callback then catches a
 *     restricted user connected from outside its policy, logs an error,
 *     counts it (getStatus orderViolations) and drops it on the next tick.
 *
 * Options (all optional):
 *   plugin_opt_state_file        /mosquitto/data/zenstier-ip-policy.json
 *   plugin_opt_exempt_usernames  zenstier-server zenstier-provisioner admin
 *
 * SPDX-License-Identifier: MIT
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cjson/cJSON.h>
#include <mosquitto.h>

#include "uthash.h"

#define PLUGIN_NAME "zenstier-ip-policy"
#define PLUGIN_VERSION "1.0"

#define CONTROL_TOPIC "$CONTROL/zenstier-ip-policy/v1"
#define RESPONSE_TOPIC "$CONTROL/zenstier-ip-policy/v1/response"
#define EVENT_TOPIC "$SYS/broker/zenstier/connections"

#define DEFAULT_STATE_FILE "/mosquitto/data/zenstier-ip-policy.json"
#define DEFAULT_EXEMPT "zenstier-server zenstier-provisioner admin"

#define MAX_CIDRS 200
#define MAX_USERNAME 256
#define MAX_EXEMPT 32
/* Refusal events per username and address, at most one per this many seconds. */
#define BLOCK_EVENT_INTERVAL_S 10
#define TICK_MS 100

#define UNUSED(x) (void)(x)

MOSQUITTO_PLUGIN_DECLARE_VERSION(5);

struct cidr {
	int family; /* 4 or 6 */
	unsigned char addr[16];
	int prefix;
	char text[64];
};

struct policy {
	char *username;
	struct cidr *cidrs;
	int count;
	/* Throttles refusal events from one address hammering the broker. */
	char last_blocked[64];
	time_t last_blocked_at;
	UT_hash_handle hh;
};

/* A live, authenticated connection of a non-exempt user. Keyed by pointer. */
struct live {
	const struct mosquitto *client;
	char *clientid;
	char *username;
	char *address;
	UT_hash_handle hh;
};

struct pending_kick {
	const struct mosquitto *client;
	char *clientid;
	struct pending_kick *next;
};

static mosquitto_plugin_id_t *plg_id = NULL;
static struct policy *policies = NULL;
static struct live *lives = NULL;
static struct pending_kick *kicks = NULL;
static char *state_file = NULL;
static char *exempt[MAX_EXEMPT];
static int exempt_count = 0;
static char load_error[256] = "";
/* Restricted users another plugin admitted from outside their policy. */
static unsigned long order_violations = 0;

/* ── Addresses ──────────────────────────────────────────────────────────── */

/* Parses an address; IPv4-mapped IPv6 becomes IPv4, a zone id is dropped. */
static int parse_address(const char *text, int *family, unsigned char out[16])
{
	char buf[64];
	unsigned char v6[16];
	static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
	char *pct;

	if(text == NULL || strlen(text) >= sizeof(buf)){
		return -1;
	}
	snprintf(buf, sizeof(buf), "%s", text);
	pct = strchr(buf, '%');
	if(pct){
		*pct = '\0';
	}

	memset(out, 0, 16);
	if(inet_pton(AF_INET, buf, out) == 1){
		*family = 4;
		return 0;
	}
	if(inet_pton(AF_INET6, buf, v6) == 1){
		if(!memcmp(v6, mapped, sizeof(mapped))){
			memcpy(out, v6 + 12, 4);
			*family = 4;
		}else{
			memcpy(out, v6, 16);
			*family = 6;
		}
		return 0;
	}
	return -1;
}

static int parse_cidr(const char *text, struct cidr *c)
{
	char buf[64];
	char *slash, *end;
	long prefix;
	int max;

	if(text == NULL || strlen(text) == 0 || strlen(text) >= sizeof(buf)){
		return -1;
	}
	snprintf(buf, sizeof(buf), "%s", text);
	slash = strchr(buf, '/');
	if(slash){
		*slash = '\0';
	}
	if(parse_address(buf, &c->family, c->addr) != 0){
		return -1;
	}
	max = c->family == 4 ? 32 : 128;
	if(slash){
		if(slash[1] == '\0'){
			return -1;
		}
		errno = 0;
		prefix = strtol(slash + 1, &end, 10);
		if(errno || *end != '\0' || prefix < 0 || prefix > max){
			return -1;
		}
		c->prefix = (int)prefix;
	}else{
		c->prefix = max;
	}
	snprintf(c->text, sizeof(c->text), "%s", text);
	return 0;
}

static int cidr_contains(const struct cidr *c, int family, const unsigned char addr[16])
{
	int full, rem;
	unsigned char mask;

	if(c->family != family){
		return 0;
	}
	full = c->prefix / 8;
	rem = c->prefix % 8;
	if(full && memcmp(c->addr, addr, (size_t)full)){
		return 0;
	}
	if(rem){
		mask = (unsigned char)(0xff << (8 - rem));
		if((c->addr[full] & mask) != (addr[full] & mask)){
			return 0;
		}
	}
	return 1;
}

static int policy_admits(const struct policy *p, const char *address)
{
	int family;
	unsigned char addr[16];

	if(address == NULL || parse_address(address, &family, addr) != 0){
		return 0;
	}
	for(int i = 0; i < p->count; i++){
		if(cidr_contains(&p->cidrs[i], family, addr)){
			return 1;
		}
	}
	return 0;
}

/* ── Policies ───────────────────────────────────────────────────────────── */

static int is_exempt(const char *username)
{
	for(int i = 0; i < exempt_count; i++){
		if(!strcmp(exempt[i], username)){
			return 1;
		}
	}
	return 0;
}

static void policy_free(struct policy *p)
{
	if(p){
		free(p->username);
		free(p->cidrs);
		free(p);
	}
}

static void policy_remove(const char *username)
{
	struct policy *p = NULL;

	HASH_FIND_STR(policies, username, p);
	if(p){
		HASH_DEL(policies, p);
		policy_free(p);
	}
}

/*
 * Parses a JSON array of ranges. strict: any bad entry fails the whole call
 * (control commands). Not strict: bad entries are skipped and logged, so a
 * damaged stored entry narrows rather than widens (state file load).
 */
static int cidrs_from_json(const cJSON *j_cidrs, struct cidr **out, int *count, int strict, char *err, size_t errlen)
{
	int n, kept = 0;
	struct cidr *list;
	const cJSON *item;

	*out = NULL;
	*count = 0;
	if(!cJSON_IsArray(j_cidrs)){
		snprintf(err, errlen, "cidrs must be an array");
		return -1;
	}
	n = cJSON_GetArraySize(j_cidrs);
	if(n > MAX_CIDRS){
		snprintf(err, errlen, "at most %d ranges", MAX_CIDRS);
		return -1;
	}
	if(n == 0){
		return 0;
	}
	list = calloc((size_t)n, sizeof(struct cidr));
	if(list == NULL){
		snprintf(err, errlen, "out of memory");
		return -1;
	}
	cJSON_ArrayForEach(item, j_cidrs){
		const char *text = cJSON_GetStringValue(item);
		if(text == NULL || parse_cidr(text, &list[kept]) != 0){
			if(strict){
				snprintf(err, errlen, "invalid range: %.64s", text ? text : "(not a string)");
				free(list);
				return -1;
			}
			mosquitto_log_printf(MOSQ_LOG_WARNING, PLUGIN_NAME ": ignoring invalid stored range %.64s",
					text ? text : "(not a string)");
			continue;
		}
		kept++;
	}
	*out = list;
	*count = kept;
	return 0;
}

/* Installs a policy. count == 0 with keep_empty admits nobody. */
static int policy_set(const char *username, struct cidr *cidrs, int count)
{
	struct policy *p;

	policy_remove(username);
	p = calloc(1, sizeof(struct policy));
	if(p == NULL){
		free(cidrs);
		return MOSQ_ERR_NOMEM;
	}
	p->username = strdup(username);
	if(p->username == NULL){
		free(cidrs);
		free(p);
		return MOSQ_ERR_NOMEM;
	}
	p->cidrs = cidrs;
	p->count = count;
	HASH_ADD_KEYPTR(hh, policies, p->username, strlen(p->username), p);
	return MOSQ_ERR_SUCCESS;
}

/* ── Persistence ────────────────────────────────────────────────────────── */

static cJSON *policies_to_json(void)
{
	cJSON *tree, *list, *entry, *ranges;
	struct policy *p, *tmp;

	tree = cJSON_CreateObject();
	if(tree == NULL){
		return NULL;
	}
	cJSON_AddNumberToObject(tree, "version", 1);
	list = cJSON_AddArrayToObject(tree, "policies");
	if(list == NULL){
		cJSON_Delete(tree);
		return NULL;
	}
	HASH_ITER(hh, policies, p, tmp){
		entry = cJSON_CreateObject();
		if(entry == NULL){
			cJSON_Delete(tree);
			return NULL;
		}
		cJSON_AddItemToArray(list, entry);
		cJSON_AddStringToObject(entry, "username", p->username);
		ranges = cJSON_AddArrayToObject(entry, "cidrs");
		for(int i = 0; ranges && i < p->count; i++){
			cJSON_AddItemToArray(ranges, cJSON_CreateString(p->cidrs[i].text));
		}
	}
	return tree;
}

/* Atomic: write a sibling file, fsync, rename over the old one. */
static int state_save(void)
{
	cJSON *tree;
	char *json;
	char *tmp_path;
	size_t len, tmp_len;
	int fd;
	ssize_t written;

	tree = policies_to_json();
	if(tree == NULL){
		return MOSQ_ERR_NOMEM;
	}
	json = cJSON_Print(tree);
	cJSON_Delete(tree);
	if(json == NULL){
		return MOSQ_ERR_NOMEM;
	}
	len = strlen(json);

	tmp_len = strlen(state_file) + 5;
	tmp_path = malloc(tmp_len);
	if(tmp_path == NULL){
		cJSON_free(json);
		return MOSQ_ERR_NOMEM;
	}
	snprintf(tmp_path, tmp_len, "%s.new", state_file);

	fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if(fd < 0){
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": cannot write %s: %s", tmp_path, strerror(errno));
		free(tmp_path);
		cJSON_free(json);
		return MOSQ_ERR_UNKNOWN;
	}
	written = write(fd, json, len);
	cJSON_free(json);
	if(written < 0 || (size_t)written != len || fsync(fd) != 0){
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": short write to %s", tmp_path);
		close(fd);
		unlink(tmp_path);
		free(tmp_path);
		return MOSQ_ERR_UNKNOWN;
	}
	close(fd);
	if(rename(tmp_path, state_file) != 0){
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": cannot replace %s: %s", state_file, strerror(errno));
		unlink(tmp_path);
		free(tmp_path);
		return MOSQ_ERR_UNKNOWN;
	}
	free(tmp_path);
	return MOSQ_ERR_SUCCESS;
}

static void state_quarantine(const char *why)
{
	char aside[4096];

	snprintf(load_error, sizeof(load_error), "%s", why);
	snprintf(aside, sizeof(aside), "%s.corrupt-%ld", state_file, (long)time(NULL));
	if(rename(state_file, aside) == 0){
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": %s; moved it to %s and started with no policies", why, aside);
	}else{
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": %s; started with no policies", why);
	}
}

static void state_load(void)
{
	FILE *f;
	long size;
	char *buf;
	cJSON *tree, *list, *entry;
	int loaded = 0;

	f = fopen(state_file, "rb");
	if(f == NULL){
		if(errno != ENOENT){
			snprintf(load_error, sizeof(load_error), "cannot open state file: %s", strerror(errno));
			mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": %s", load_error);
		}
		return;
	}
	if(fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0){
		fclose(f);
		state_quarantine("cannot read state file");
		return;
	}
	buf = malloc((size_t)size + 1);
	if(buf == NULL){
		fclose(f);
		snprintf(load_error, sizeof(load_error), "out of memory reading state file");
		return;
	}
	if(size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size){
		free(buf);
		fclose(f);
		state_quarantine("cannot read state file");
		return;
	}
	buf[size] = '\0';
	fclose(f);

	tree = cJSON_Parse(buf);
	free(buf);
	list = tree ? cJSON_GetObjectItem(tree, "policies") : NULL;
	if(!cJSON_IsArray(list)){
		cJSON_Delete(tree);
		state_quarantine("state file is not valid");
		return;
	}
	cJSON_ArrayForEach(entry, list){
		const char *username = cJSON_GetStringValue(cJSON_GetObjectItem(entry, "username"));
		struct cidr *cidrs;
		int count;
		char err[128];

		if(username == NULL || strlen(username) == 0 || strlen(username) > MAX_USERNAME || is_exempt(username)){
			continue;
		}
		if(cidrs_from_json(cJSON_GetObjectItem(entry, "cidrs"), &cidrs, &count, 0, err, sizeof(err)) != 0){
			/* Restricted, but the ranges are unusable: admit nobody. */
			cidrs = NULL;
			count = 0;
		}
		if(policy_set(username, cidrs, count) == MOSQ_ERR_SUCCESS){
			loaded++;
		}
	}
	cJSON_Delete(tree);
	mosquitto_log_printf(MOSQ_LOG_INFO, PLUGIN_NAME ": loaded %d policies from %s", loaded, state_file);
}

/* ── Events ─────────────────────────────────────────────────────────────── */

static void publish_event(const char *event, const char *username, const char *clientid,
		const char *address, int listener_port, const char *reason)
{
	cJSON *j;
	char *payload;

	j = cJSON_CreateObject();
	if(j == NULL){
		return;
	}
	cJSON_AddNumberToObject(j, "v", 1);
	cJSON_AddStringToObject(j, "event", event);
	cJSON_AddStringToObject(j, "username", username);
	if(clientid){
		cJSON_AddStringToObject(j, "clientid", clientid);
	}
	if(address){
		cJSON_AddStringToObject(j, "address", address);
	}else{
		cJSON_AddNullToObject(j, "address");
	}
	if(listener_port > 0){
		cJSON_AddNumberToObject(j, "listenerPort", listener_port);
	}
	if(reason){
		cJSON_AddStringToObject(j, "reason", reason);
	}
	cJSON_AddNumberToObject(j, "ts", (double)time(NULL));

	payload = cJSON_PrintUnformatted(j);
	cJSON_Delete(j);
	if(payload == NULL){
		return;
	}
	mosquitto_broker_publish_copy(NULL, EVENT_TOPIC, (int)strlen(payload), payload, 1, false, NULL);
	cJSON_free(payload);
}

/* ── Live connections ───────────────────────────────────────────────────── */

static void live_remove(const struct mosquitto *client)
{
	struct live *l = NULL;

	HASH_FIND_PTR(lives, &client, l);
	if(l){
		HASH_DEL(lives, l);
		free(l->clientid);
		free(l->username);
		free(l->address);
		free(l);
	}
}

static void live_add(const struct mosquitto *client, const char *clientid, const char *username, const char *address)
{
	struct live *l;

	live_remove(client);
	l = calloc(1, sizeof(struct live));
	if(l == NULL){
		return;
	}
	l->client = client;
	l->clientid = strdup(clientid ? clientid : "");
	l->username = strdup(username);
	l->address = address ? strdup(address) : NULL;
	if(l->clientid == NULL || l->username == NULL){
		free(l->clientid);
		free(l->username);
		free(l->address);
		free(l);
		return;
	}
	HASH_ADD_PTR(lives, client, l);
}

/* Disconnects a client on the next tick (kicking from inside a callback is unsafe). */
static int queue_kick(const struct mosquitto *client, const char *clientid)
{
	struct pending_kick *k = calloc(1, sizeof(struct pending_kick));

	if(k == NULL){
		return -1;
	}
	k->client = client;
	k->clientid = strdup(clientid ? clientid : "");
	if(k->clientid == NULL){
		free(k);
		return -1;
	}
	k->next = kicks;
	kicks = k;
	return 0;
}

/* Queues live sessions of `username` that its (new) policy does not admit. */
static int queue_kicks_for(const char *username, const struct policy *p)
{
	struct live *l, *tmp;
	int queued = 0;

	HASH_ITER(hh, lives, l, tmp){
		if(strcmp(l->username, username)){
			continue;
		}
		if(p == NULL || policy_admits(p, l->address)){
			continue;
		}
		if(queue_kick(l->client, l->clientid) != 0){
			continue;
		}
		publish_event("kicked", l->username, l->clientid, l->address, mosquitto_client_port(l->client), "policy_changed");
		mosquitto_log_printf(MOSQ_LOG_NOTICE, PLUGIN_NAME ": disconnecting %s (%s) from %s: no longer allowed",
				l->clientid, l->username, l->address ? l->address : "unknown address");
		queued++;
	}
	return queued;
}

/* ── Callbacks ──────────────────────────────────────────────────────────── */

static int on_basic_auth(int event, void *event_data, void *userdata)
{
	struct mosquitto_evt_basic_auth *ed = event_data;
	struct policy *p = NULL;
	const char *address;
	time_t now;

	UNUSED(event);
	UNUSED(userdata);

	if(ed->username == NULL || is_exempt(ed->username)){
		return MOSQ_ERR_PLUGIN_IGNORE;
	}
	HASH_FIND_STR(policies, ed->username, p);
	if(p == NULL){
		return MOSQ_ERR_PLUGIN_IGNORE;
	}
	address = mosquitto_client_address(ed->client);
	if(policy_admits(p, address)){
		return MOSQ_ERR_PLUGIN_IGNORE;
	}

	now = time(NULL);
	if(strcmp(p->last_blocked, address ? address : "") || now - p->last_blocked_at >= BLOCK_EVENT_INTERVAL_S){
		snprintf(p->last_blocked, sizeof(p->last_blocked), "%s", address ? address : "");
		p->last_blocked_at = now;
		/* The password has NOT been checked: this plugin runs before dynsec. */
		publish_event("blocked", ed->username, mosquitto_client_id(ed->client), address,
				mosquitto_client_port(ed->client), "not_listed");
		mosquitto_log_printf(MOSQ_LOG_NOTICE, PLUGIN_NAME ": refused %s from %s: address not allowed",
				ed->username, address ? address : "unknown address");
	}
	return MOSQ_ERR_AUTH;
}

static int on_connect(int event, void *event_data, void *userdata)
{
	struct mosquitto_evt_connect *ed = event_data;
	const char *username, *clientid, *address;

	UNUSED(event);
	UNUSED(userdata);

	username = mosquitto_client_username(ed->client);
	if(username == NULL || is_exempt(username)){
		return MOSQ_ERR_SUCCESS;
	}
	clientid = mosquitto_client_id(ed->client);
	address = mosquitto_client_address(ed->client);

	/*
	 * Only possible when an authentication plugin listed BEFORE this one
	 * admitted the client, i.e. the config has the plugins in the wrong
	 * order. Undo it rather than trust it.
	 */
	struct policy *p = NULL;
	HASH_FIND_STR(policies, username, p);
	if(p && !policy_admits(p, address)){
		order_violations++;
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": %s was admitted from %s outside its policy by an "
				"earlier plugin; disconnecting. Load zenstier_ip_policy.so BEFORE mosquitto_dynamic_security.so.",
				username, address ? address : "unknown address");
		queue_kick(ed->client, clientid);
		publish_event("blocked", username, clientid, address, mosquitto_client_port(ed->client), "plugin_order");
		return MOSQ_ERR_SUCCESS;
	}

	live_add(ed->client, clientid, username, address);
	publish_event("connect", username, clientid, address, mosquitto_client_port(ed->client), NULL);
	return MOSQ_ERR_SUCCESS;
}

static int on_disconnect(int event, void *event_data, void *userdata)
{
	UNUSED(userdata);

	if(event == MOSQ_EVT_DISCONNECT){
		struct mosquitto_evt_disconnect *ed = event_data;
		live_remove(ed->client);
	}else if(event == MOSQ_EVT_CLIENT_OFFLINE){
		struct mosquitto_evt_client_offline *ed = event_data;
		live_remove(ed->client);
	}
	return MOSQ_ERR_SUCCESS;
}

static int on_tick(int event, void *event_data, void *userdata)
{
	struct mosquitto_evt_tick *ed = event_data;
	struct pending_kick *k, *next;

	UNUSED(event);
	UNUSED(userdata);

	k = kicks;
	kicks = NULL;
	while(k){
		next = k->next;
		/* Only if the id still names the same connection. */
		if(mosquitto_client(k->clientid) == k->client){
			mosquitto_kick_client_by_clientid(k->clientid, false);
		}
		free(k->clientid);
		free(k);
		k = next;
	}
	ed->next_ms = TICK_MS;
	return MOSQ_ERR_SUCCESS;
}

/* ── Control ────────────────────────────────────────────────────────────── */

static int need_save = 0;

/* Like mosquitto_control_command_reply, with a data object. */
static void reply_data(struct mosquitto_control_cmd *cmd, cJSON *data)
{
	cJSON *j = cJSON_CreateObject();

	if(j == NULL){
		cJSON_Delete(data);
		return;
	}
	cJSON_AddStringToObject(j, "command", cmd->command_name);
	if(data){
		cJSON_AddItemToObject(j, "data", data);
	}
	if(cmd->correlation_data){
		cJSON_AddStringToObject(j, "correlationData", cmd->correlation_data);
	}
	cJSON_AddItemToArray(cmd->j_responses, j);
}

static const char *command_username(struct mosquitto_control_cmd *cmd)
{
	const char *username = cJSON_GetStringValue(cJSON_GetObjectItem(cmd->j_command, "username"));

	if(username == NULL || strlen(username) == 0 || strlen(username) > MAX_USERNAME){
		mosquitto_control_command_reply(cmd, "Invalid/missing username");
		return NULL;
	}
	if(is_exempt(username)){
		mosquitto_control_command_reply(cmd, "Username is protected and cannot be restricted");
		return NULL;
	}
	return username;
}

static int process_set(struct mosquitto_control_cmd *cmd)
{
	const char *username = command_username(cmd);
	struct cidr *cidrs;
	struct policy *p = NULL;
	int count, kicked;
	char err[128];
	cJSON *data;

	if(username == NULL){
		return MOSQ_ERR_INVAL;
	}
	if(cidrs_from_json(cJSON_GetObjectItem(cmd->j_command, "cidrs"), &cidrs, &count, 1, err, sizeof(err)) != 0){
		mosquitto_control_command_reply(cmd, err);
		return MOSQ_ERR_INVAL;
	}
	if(count == 0){
		policy_remove(username);
		kicked = 0;
	}else{
		if(policy_set(username, cidrs, count) != MOSQ_ERR_SUCCESS){
			mosquitto_control_command_reply(cmd, "Out of memory");
			return MOSQ_ERR_NOMEM;
		}
		HASH_FIND_STR(policies, username, p);
		kicked = queue_kicks_for(username, p);
	}
	need_save = 1;
	mosquitto_log_printf(MOSQ_LOG_INFO, PLUGIN_NAME ": %s/%s | setPolicy %s (%d ranges)",
			mosquitto_client_id(cmd->client), mosquitto_client_username(cmd->client), username, count);

	data = cJSON_CreateObject();
	if(data){
		cJSON_AddNumberToObject(data, "kicked", kicked);
	}
	reply_data(cmd, data);
	return MOSQ_ERR_SUCCESS;
}

static int process_delete(struct mosquitto_control_cmd *cmd)
{
	const char *username = command_username(cmd);

	if(username == NULL){
		return MOSQ_ERR_INVAL;
	}
	policy_remove(username);
	need_save = 1;
	mosquitto_control_command_reply(cmd, NULL);
	return MOSQ_ERR_SUCCESS;
}

static int process_list(struct mosquitto_control_cmd *cmd)
{
	cJSON *tree = policies_to_json();
	cJSON *data, *list;

	if(tree == NULL){
		mosquitto_control_command_reply(cmd, "Out of memory");
		return MOSQ_ERR_NOMEM;
	}
	list = cJSON_DetachItemFromObject(tree, "policies");
	cJSON_Delete(tree);
	data = cJSON_CreateObject();
	if(data == NULL){
		cJSON_Delete(list);
		mosquitto_control_command_reply(cmd, "Out of memory");
		return MOSQ_ERR_NOMEM;
	}
	cJSON_AddItemToObject(data, "policies", list);
	reply_data(cmd, data);
	return MOSQ_ERR_SUCCESS;
}

static int process_connections(struct mosquitto_control_cmd *cmd)
{
	cJSON *data = cJSON_CreateObject();
	cJSON *list = data ? cJSON_AddArrayToObject(data, "connections") : NULL;
	struct live *l, *tmp;

	if(list == NULL){
		cJSON_Delete(data);
		mosquitto_control_command_reply(cmd, "Out of memory");
		return MOSQ_ERR_NOMEM;
	}
	HASH_ITER(hh, lives, l, tmp){
		/* Drop an entry whose connection is gone without an event. */
		if(mosquitto_client(l->clientid) != l->client){
			HASH_DEL(lives, l);
			free(l->clientid);
			free(l->username);
			free(l->address);
			free(l);
			continue;
		}
		cJSON *entry = cJSON_CreateObject();
		if(entry == NULL){
			break;
		}
		cJSON_AddStringToObject(entry, "username", l->username);
		cJSON_AddStringToObject(entry, "clientid", l->clientid);
		if(l->address){
			cJSON_AddStringToObject(entry, "address", l->address);
		}else{
			cJSON_AddNullToObject(entry, "address");
		}
		cJSON_AddItemToArray(list, entry);
	}
	reply_data(cmd, data);
	return MOSQ_ERR_SUCCESS;
}

static int process_status(struct mosquitto_control_cmd *cmd)
{
	cJSON *data = cJSON_CreateObject();
	cJSON *ex;

	if(data == NULL){
		mosquitto_control_command_reply(cmd, "Out of memory");
		return MOSQ_ERR_NOMEM;
	}
	cJSON_AddStringToObject(data, "plugin", PLUGIN_NAME);
	cJSON_AddStringToObject(data, "version", PLUGIN_VERSION);
	cJSON_AddNumberToObject(data, "policies", HASH_COUNT(policies));
	cJSON_AddNumberToObject(data, "connections", HASH_COUNT(lives));
	cJSON_AddStringToObject(data, "stateFile", state_file);
	if(load_error[0]){
		cJSON_AddStringToObject(data, "loadError", load_error);
	}
	cJSON_AddNumberToObject(data, "orderViolations", (double)order_violations);
	ex = cJSON_AddArrayToObject(data, "exemptUsernames");
	for(int i = 0; ex && i < exempt_count; i++){
		cJSON_AddItemToArray(ex, cJSON_CreateString(exempt[i]));
	}
	reply_data(cmd, data);
	return MOSQ_ERR_SUCCESS;
}

static int handle_command(struct mosquitto_control_cmd *cmd, void *userdata)
{
	UNUSED(userdata);

	if(!strcasecmp(cmd->command_name, "setPolicy")){
		return process_set(cmd);
	}else if(!strcasecmp(cmd->command_name, "deletePolicy")){
		return process_delete(cmd);
	}else if(!strcasecmp(cmd->command_name, "listPolicies")){
		return process_list(cmd);
	}else if(!strcasecmp(cmd->command_name, "listConnections")){
		return process_connections(cmd);
	}else if(!strcasecmp(cmd->command_name, "getStatus")){
		return process_status(cmd);
	}
	mosquitto_control_command_reply(cmd, "Unknown command");
	return MOSQ_ERR_INVAL;
}

static int on_control(int event, void *event_data, void *userdata)
{
	int rc;

	UNUSED(event);

	need_save = 0;
	rc = mosquitto_control_generic_callback(event_data, RESPONSE_TOPIC, userdata, handle_command);
	if(need_save){
		if(state_save() == MOSQ_ERR_SUCCESS){
			load_error[0] = '\0';
		}
	}
	return rc;
}

/* ── Lifecycle ──────────────────────────────────────────────────────────── */

static void parse_exempt(const char *value)
{
	char *copy, *tok, *save = NULL;

	for(int i = 0; i < exempt_count; i++){
		free(exempt[i]);
	}
	exempt_count = 0;
	copy = strdup(value);
	if(copy == NULL){
		return;
	}
	for(tok = strtok_r(copy, " ,\t", &save); tok && exempt_count < MAX_EXEMPT; tok = strtok_r(NULL, " ,\t", &save)){
		exempt[exempt_count] = strdup(tok);
		if(exempt[exempt_count]){
			exempt_count++;
		}
	}
	free(copy);
}

int mosquitto_plugin_init(mosquitto_plugin_id_t *identifier, void **user_data, struct mosquitto_opt *opts, int opt_count)
{
	const char *state = DEFAULT_STATE_FILE;
	const char *ex = DEFAULT_EXEMPT;
	int rc;

	UNUSED(user_data);

	plg_id = identifier;
	mosquitto_plugin_set_info(identifier, PLUGIN_NAME, PLUGIN_VERSION);

	for(int i = 0; i < opt_count; i++){
		if(!strcasecmp(opts[i].key, "state_file")){
			state = opts[i].value;
		}else if(!strcasecmp(opts[i].key, "exempt_usernames")){
			ex = opts[i].value;
		}
	}
	state_file = strdup(state);
	if(state_file == NULL){
		return MOSQ_ERR_NOMEM;
	}
	parse_exempt(ex);
	state_load();

	if((rc = mosquitto_callback_register(plg_id, MOSQ_EVT_BASIC_AUTH, on_basic_auth, NULL, NULL))
			|| (rc = mosquitto_callback_register(plg_id, MOSQ_EVT_CONNECT, on_connect, NULL, NULL))
			|| (rc = mosquitto_callback_register(plg_id, MOSQ_EVT_DISCONNECT, on_disconnect, NULL, NULL))
			|| (rc = mosquitto_callback_register(plg_id, MOSQ_EVT_CLIENT_OFFLINE, on_disconnect, NULL, NULL))
			|| (rc = mosquitto_callback_register(plg_id, MOSQ_EVT_TICK, on_tick, NULL, NULL))
			|| (rc = mosquitto_callback_register(plg_id, MOSQ_EVT_CONTROL, on_control, CONTROL_TOPIC, NULL))){
		mosquitto_log_printf(MOSQ_LOG_ERR, PLUGIN_NAME ": could not register callbacks (%d)", rc);
		return rc;
	}
	mosquitto_log_printf(MOSQ_LOG_INFO, PLUGIN_NAME " %s: %d policies, %d exempt usernames, state in %s",
			PLUGIN_VERSION, HASH_COUNT(policies), exempt_count, state_file);
	return MOSQ_ERR_SUCCESS;
}

int mosquitto_plugin_cleanup(void *user_data, struct mosquitto_opt *opts, int opt_count)
{
	struct policy *p, *ptmp;
	struct live *l, *ltmp;
	struct pending_kick *k, *next;

	UNUSED(user_data);
	UNUSED(opts);
	UNUSED(opt_count);

	HASH_ITER(hh, policies, p, ptmp){
		HASH_DEL(policies, p);
		policy_free(p);
	}
	HASH_ITER(hh, lives, l, ltmp){
		HASH_DEL(lives, l);
		free(l->clientid);
		free(l->username);
		free(l->address);
		free(l);
	}
	for(k = kicks; k; k = next){
		next = k->next;
		free(k->clientid);
		free(k);
	}
	kicks = NULL;
	for(int i = 0; i < exempt_count; i++){
		free(exempt[i]);
	}
	exempt_count = 0;
	free(state_file);
	state_file = NULL;
	return MOSQ_ERR_SUCCESS;
}
