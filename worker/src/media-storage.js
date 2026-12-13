import { objectKey, sizes, renderer } from "./media.js";

const encode = value => new TextEncoder().encode(value);
const crcTable = Uint32Array.from({ length: 256 }, (_, i) => {
  for (let j = 0; j < 8; j++) i = (i >>> 1) ^ ((i & 1) ? 0xedb88320 : 0);
  return i;
});

function crc32(bytes) {
  let crc = -1;
  for (let i = 0; i < bytes.length; i++) crc = (crc >>> 8) ^ crcTable[(crc ^ bytes[i]) & 255];
  return (crc ^ -1) >>> 0;
}

// A small, bounded ZIP_STORED archive. The Worker owns every filename and byte
// range. Only the five image bodies come from the rendering job.
export function makeKit(item, theme, images) {
  const files = Object.entries(images).map(([name, data]) => [name + ".png", data]);
  files.push(["evidence.json", encode(JSON.stringify({ ...item, theme, renderer }, null, 2))],
    ["alt.txt", encode(item.alt + "\n")]);
  for (const [platform, text] of Object.entries(item.captions[theme])) files.push([platform + ".txt", encode(text + "\n")]);
  const archive = new Uint8Array(files.reduce((sum, [name, data]) => sum + 76 + 2 * name.length + data.length, 22));
  const view = new DataView(archive.buffer);
  let pos = 0;
  const u16 = n => { view.setUint16(pos, n, true); pos += 2; };
  const u32 = n => { view.setUint32(pos, n, true); pos += 4; };
  const put = data => { archive.set(data, pos); pos += data.length; };
  const ranges = {};
  const central = [];
  for (const [name, data] of files) {
    const start = pos;
    const crc = crc32(data);
    const header = () => {
      u16(20); u16(0); u16(0); u16(0); u16(33);
      u32(crc); u32(data.length); u32(data.length); u16(name.length); u16(0);
    };
    u32(0x04034b50); header(); put(encode(name));
    if (name.endsWith(".png")) ranges[name.slice(0, -4)] = { offset: pos, length: data.length };
    put(data);
    central.push(() => {
      u32(0x02014b50); u16(20); header(); u16(0); u16(0); u16(0); u32(0); u32(start); put(encode(name));
    });
  }
  const offset = pos;
  for (const write of central) write();
  const length = pos - offset;
  u32(0x06054b50); u16(0); u16(0); u16(files.length); u16(files.length); u32(length); u32(offset); u16(0);
  return { archive, ranges };
}

function decodeImage(base64) {
  if (typeof Uint8Array.fromBase64 === "function") return Uint8Array.fromBase64(base64);
  const raw = atob(base64);
  const data = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) data[i] = raw.charCodeAt(i);
  return data;
}

export async function uploadKit(bucket, item, theme, body) {
  const images = {};
  for (const [name, [width, height]] of Object.entries(sizes)) {
    const b64 = body?.[name];
    if (typeof b64 !== "string" || !b64.startsWith("iVBORw0KGgo") || b64.length > 2_800_000)
      return new Response("Invalid image", { status: 400 });
    let data;
    try { data = decodeImage(b64); }
    catch { return new Response("Invalid image", { status: 400 }); }
    if (data.length < 45 || new DataView(data.buffer).getUint32(16) !== width ||
        new DataView(data.buffer).getUint32(20) !== height ||
        data.slice(-8).join() !== "73,69,78,68,174,66,96,130") return new Response("Invalid PNG", { status: 400 });
    images[name] = data;
  }
  const { archive, ranges } = makeKit(item, theme, images);
  const object = await bucket.put(objectKey(item.key, theme), archive, {
    onlyIf: { etagDoesNotMatch: "*" },
    sha256: await crypto.subtle.digest("SHA-256", archive),
    customMetadata: { ranges: JSON.stringify(ranges) },
  });
  return new Response(null, { status: object ? 201 : 204 });
}

export async function download(bucket, item, theme, file, head) {
  const key = objectKey(item.key, theme);
  const meta = await bucket.head(key);
  if (!meta) return new Response(null, { status: 404 });
  const zip = file === "kit.zip";
  const range = zip ? null : JSON.parse(meta.customMetadata.ranges)[file.slice(0, -4)];
  if (!zip && (!range || range.offset + range.length > meta.size)) throw Error("Invalid media range");
  const headers = {
    "content-type": zip ? "application/zip" : "image/png",
    "content-length": String(zip ? meta.size : range.length),
    "cache-control": "public, max-age=60, must-revalidate",
    "x-content-type-options": "nosniff",
  };
  if (zip) headers["content-disposition"] = 'attachment; filename="getpatched-' + item.key.slice(0, 10) + '-' + theme + '.zip"';
  const object = head ? meta : await bucket.get(key, range ? { range } : {});
  if (!object || object.etag !== meta.etag) throw Error("Media changed during read");
  return new Response(head ? null : object.body, { headers });
}
