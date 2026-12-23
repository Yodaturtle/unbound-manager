import { isIPv4, normalizeIPv6 } from "../lib/dns";

/** Accepts addresses and CIDR networks. */
export function cleanNetwork(raw: string): string {
  const [ip, bits, extra] = raw.trim().split("/");
  const four = isIPv4(ip);
  const address = four ? ip : normalizeIPv6(ip);
  if (!address || extra !== undefined) return "";
  if (bits === undefined) return `${address}/${four ? 32 : 128}`;
  return /^\d{1,3}$/.test(bits) && Number(bits) <= (four ? 32 : 128) ? `${address}/${Number(bits)}` : "";
}
