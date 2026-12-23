export interface ListSource { url: string; fetchedAt: string; entries: number; error: string }
export interface ListSettings { schedule: string; providers: { id: string; name: string; group: string }[]; sources: ListSource[]; targets: string }

/** Freely available lists that are offered as suggestions. */
export const knownLists = [
  { name: "StevenBlack hosts", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" },
  { name: "AdGuard DNS filter", url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt" },
  { name: "OISD small", url: "https://small.oisd.nl/domainswild2" },
];
