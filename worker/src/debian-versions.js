// Debian version ordering, following the same rules as scripts/debian_versions.py.
function versionParts(version) {
  if (typeof version !== "string" || version.length > 256 || !/^[0-9][0-9A-Za-z.+:~-]*$/.test(version)) {
    throw new Error("invalid Debian version");
  }
  const colon = version.indexOf(":");
  const epoch = colon < 0 ? "0" : version.slice(0, colon);
  const rest = version.slice(colon + 1);
  const dash = rest.lastIndexOf("-");
  const upstream = dash < 0 ? rest : rest.slice(0, dash);
  const revision = dash < 0 ? "0" : rest.slice(dash + 1);
  if (!/^\d+$/.test(epoch) || !/^[0-9][0-9A-Za-z.+:~-]*$/.test(upstream) || !/^[0-9A-Za-z.+~]+$/.test(revision)) {
    throw new Error("invalid Debian version");
  }
  return [BigInt(epoch), upstream, revision];
}

const isDigit = (char) => char !== undefined && char >= "0" && char <= "9";
const nonDigit = (char) => char !== undefined && !isDigit(char);

function order(char) {
  if (char === "~") return -1;
  if (!nonDigit(char)) return 0;
  return char.charCodeAt(0) + (/[A-Za-z]/.test(char) ? 0 : 256);
}

function compareParts(left, right) {
  let i = 0;
  let j = 0;
  while (i < left.length || j < right.length) {
    while (nonDigit(left[i]) || nonDigit(right[j])) {
      const difference = order(left[i]) - order(right[j]);
      if (difference) return Math.sign(difference);
      if (nonDigit(left[i])) i++;
      if (nonDigit(right[j])) j++;
    }
    while (left[i] === "0") i++;
    while (right[j] === "0") j++;
    let difference = 0;
    while (isDigit(left[i]) && isDigit(right[j])) {
      if (!difference) difference = left.charCodeAt(i) - right.charCodeAt(j);
      i++;
      j++;
    }
    if (isDigit(left[i])) return 1;
    if (isDigit(right[j])) return -1;
    if (difference) return Math.sign(difference);
  }
  return 0;
}

export function compareDebianVersions(left, right) {
  const [leftEpoch, leftUpstream, leftRevision] = versionParts(left);
  const [rightEpoch, rightUpstream, rightRevision] = versionParts(right);
  if (leftEpoch !== rightEpoch) return leftEpoch < rightEpoch ? -1 : 1;
  return compareParts(leftUpstream, rightUpstream) || compareParts(leftRevision, rightRevision);
}
