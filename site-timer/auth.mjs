const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
const encode = bytes => btoa(String.fromCharCode(...bytes))
  .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
const json = value => encode(new TextEncoder().encode(JSON.stringify(value)));

export async function installationToken(env, now, request = fetch) {
  const { TIMER_APP_ID: app, TIMER_INSTALLATION_ID: installation, TIMER_KEY: key } = env;
  if (!/^\d+$/.test(app) || !/^\d+$/.test(installation) || !key) {
    throw new Error("Missing timer App configuration");
  }
  const seconds = Math.floor(now / 1000);
  const claims = json({ iat: seconds - 60, exp: seconds + 480, iss: app });
  const unsigned = json({ alg: "RS256", typ: "JWT" }) + "." + claims;
  const privateKey = await crypto.subtle.importKey("pkcs8",
    Uint8Array.from(atob(key), c => c.charCodeAt(0)), algorithm, false, ["sign"]);
  const signature = await crypto.subtle.sign(algorithm, privateKey, new TextEncoder().encode(unsigned));
  const result = await request(`https://api.github.com/app/installations/${installation}/access_tokens`, {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(10000),
    headers: {
      "User-Agent": "getpatched-site-timer",
      "Content-Type": "application/json",
      Authorization: `Bearer ${unsigned}.${encode(new Uint8Array(signature))}`,
    },
    body: JSON.stringify({ repository_ids: [1433070541], permissions: { actions: "write" } }),
  });
  if (!result.ok) throw new Error(`Timer App authentication HTTP ${result.status}`);
  const data = await result.json();
  if (!data.token || data.permissions?.actions !== "write" || !(Date.parse(data.expires_at) > now)) {
    throw new Error("Invalid timer installation grant");
  }
  return data.token;
}
