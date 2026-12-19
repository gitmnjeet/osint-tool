import {
  Cpu,
  Globe,
  Link2,
  Hash,
  Network,
  ShieldCheck,
  Database,
} from "lucide-react";

export const NODE_TYPE_META = {
  IP_ADDRESS: {
    label: "IP Address",
    shortLabel: "IP",
    Icon: Cpu,
    accentHex: "#8B5CF6",
    borderClass: "border-[#8B5CF6]/55",
    badgeClass: "border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-[#C4B5FD]",
    iconBgClass: "bg-[#8B5CF6]/20 text-[#A855F7]",
  },
  DOMAIN: {
    label: "Domain",
    shortLabel: "Domain",
    Icon: Globe,
    accentHex: "#A855F7",
    borderClass: "border-[#A855F7]/55",
    badgeClass: "border-[#A855F7]/40 bg-[#A855F7]/15 text-[#E9D5FF]",
    iconBgClass: "bg-[#A855F7]/20 text-[#C084FC]",
  },
  URL: {
    label: "URL",
    shortLabel: "URL",
    Icon: Link2,
    accentHex: "#D946EF",
    borderClass: "border-[#D946EF]/55",
    badgeClass: "border-[#D946EF]/40 bg-[#D946EF]/15 text-[#F5D0FE]",
    iconBgClass: "bg-[#D946EF]/20 text-[#D946EF]",
  },
  FILE_HASH: {
    label: "File Hash",
    shortLabel: "Hash",
    Icon: Hash,
    accentHex: "#EC4899",
    borderClass: "border-[#EC4899]/55",
    badgeClass: "border-[#EC4899]/40 bg-[#EC4899]/15 text-[#FBCFE8]",
    iconBgClass: "bg-[#EC4899]/20 text-[#EC4899]",
  },
  DNS_RECORD: {
    label: "DNS Record",
    shortLabel: "DNS",
    Icon: Network,
    accentHex: "#38BDF8",
    borderClass: "border-sky-400/50",
    badgeClass: "border-sky-400/40 bg-sky-400/15 text-sky-200",
    iconBgClass: "bg-sky-400/20 text-sky-300",
  },
  CERTIFICATE: {
    label: "Certificate",
    shortLabel: "Cert",
    Icon: ShieldCheck,
    accentHex: "#22C55E",
    borderClass: "border-[#22C55E]/50",
    badgeClass: "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#BBF7D0]",
    iconBgClass: "bg-[#22C55E]/20 text-[#22C55E]",
  },
  EVIDENCE_RECORD: {
    label: "Evidence Record",
    shortLabel: "Evidence",
    Icon: Database,
    accentHex: "#F59E0B",
    borderClass: "border-[#F59E0B]/50",
    badgeClass: "border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FDE68A]",
    iconBgClass: "bg-[#F59E0B]/20 text-[#F5B942]",
  },
};

export const EDGE_TYPE_OPTIONS = [
  { value: "SHARED_IP", label: "Shared IP" },
  { value: "DNS_MATCH", label: "DNS Match" },
  { value: "CERTIFICATE_OVERLAP", label: "Certificate Overlap" },
  { value: "URL_DOMAIN_LINK", label: "URL-Domain Link" },
  { value: "FILE_HASH_MATCH", label: "File Hash Match" },
];

export const CONFIDENCE_COLORS = {
  HIGH: "#22C55E",
  MEDIUM: "#A855F7",
  LOW: "#F5B942",
  INSUFFICIENT_DATA: "#96919F",
};
