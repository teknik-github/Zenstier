# Zenstier broker: the stock Mosquitto image plus the zenstier-ip-policy
# plugin (ip-policy/zenstier_ip_policy.c), which binds each device credential
# to the source addresses it may connect from.
#
# The plugin is compiled against the headers of the exact Mosquitto release
# the runtime image ships, verified by checksum. The base image is pinned by
# digest (eclipse-mosquitto:2.1.2-alpine; `docker buildx imagetools inspect`
# prints it). Bump all four together.
ARG MOSQUITTO_VERSION=2.1.2
ARG MOSQUITTO_IMAGE_DIGEST=sha256:6f8d8a947c506f8a2290ec65cd4bd2bc7cb4d43fb5f6271f861cb013e2ef9797

FROM eclipse-mosquitto:${MOSQUITTO_VERSION}-alpine@${MOSQUITTO_IMAGE_DIGEST} AS build
ARG MOSQUITTO_VERSION
ARG MOSQUITTO_SHA256=fd905380691ac65ea5a93779e8214941829e3d6e038d5edff9eac5fd74cbed02
RUN apk add --no-cache build-base cjson-dev
WORKDIR /build
RUN wget -q "https://mosquitto.org/files/source/mosquitto-${MOSQUITTO_VERSION}.tar.gz" \
 && echo "${MOSQUITTO_SHA256}  mosquitto-${MOSQUITTO_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "mosquitto-${MOSQUITTO_VERSION}.tar.gz" \
      "mosquitto-${MOSQUITTO_VERSION}/include" "mosquitto-${MOSQUITTO_VERSION}/deps" \
 && mv "mosquitto-${MOSQUITTO_VERSION}" mosquitto
COPY ip-policy/zenstier_ip_policy.c .
RUN gcc -std=gnu99 -O2 -Wall -Wextra -Werror -fPIC -shared \
      -I mosquitto/include -I mosquitto/deps \
      zenstier_ip_policy.c -o zenstier_ip_policy.so -lcjson

FROM eclipse-mosquitto:${MOSQUITTO_VERSION}-alpine@${MOSQUITTO_IMAGE_DIGEST}
COPY --from=build /build/zenstier_ip_policy.so /usr/lib/zenstier_ip_policy.so
