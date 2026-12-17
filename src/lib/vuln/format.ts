/** Display helpers shared by server pages and client components. */

export function osvUrl(id: string): string {
  return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
}

/** Timestamps render in UTC so server and browser agree on the text. */
export function utc(iso: string): string {
  return `${iso.replace("T", " ").slice(0, 16)} UTC`;
}
