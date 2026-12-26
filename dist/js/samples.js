// Sample data generators — everything is synthetic and stays in the browser.

function mulberry32(a) {
  return function () {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const MONTHS = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];

function stamp(d) {
  const p = (n) => String(n).padStart(2, "0");
  const off = -d.getTimezoneOffset();
  const sign = off >= 0 ? "+" : "-";
  const oh = p(Math.floor(Math.abs(off) / 60));
  const om = p(Math.abs(off) % 60);
  return `${p(d.getDate())}/${MONTHS[d.getMonth()]}/${d.getFullYear()}:${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())} ${sign}${oh}${om}`;
}

function sampleAccess() {
  const rnd = mulberry32(20261226);
  const now = new Date();
  now.setSeconds(0, 0);
  const start = new Date(now.getTime() - 59 * 60000);
  const ips = [];
  for (let i = 0; i < 26; i++) ips.push(`${10 + Math.floor(rnd() * 240)}.${Math.floor(rnd() * 250)}.${Math.floor(rnd() * 250)}.${1 + Math.floor(rnd() * 250)}`);
  ips.push("198.51.100.7", "198.51.100.23", "203.0.113.44", "203.0.113.9", "203.0.113.77");
  const paths = ["/", "/products", "/products/category/desks", "/products/category/chairs", "/cart", "/checkout", "/about", "/contact", "/blog/2026-workspace-trends", "/api/v1/quote", "/assets/app.js", "/assets/styles.css", "/robots.txt", "/sitemap.xml", "/search?q=desk", "/login"];
  const scan = ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/", "/api/v1/../.env", "/vendor/phpunit/phpunit/phpunit", "/.aws/credentials", "/actuator/health", "/server-status"];
  const uas = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "curl/8.7.1",
    "python-requests/2.32.3",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36",
  ];
  const lines = [];
  for (let i = 0; i < 520; i++) {
    const t = new Date(start.getTime() + Math.floor(rnd() * 60 * 60 * 1000));
    const r = rnd();
    let ip, method = "GET", path, status = 200, bytes = 0, ua;
    if (r < 0.09) {
      ip = ips[ips.length - 3 + Math.floor(rnd() * 2)];
      path = scan[Math.floor(rnd() * scan.length)];
      status = 404; bytes = 180 + Math.floor(rnd() * 90);
      ua = rnd() < 0.5 ? "curl/8.7.1" : "python-requests/2.32.3";
    } else if (r < 0.12) {
      ip = ips[ips.length - 1];
      method = "POST"; path = "/api/v1/quote"; status = rnd() < 0.6 ? 500 : 200;
      bytes = status === 500 ? 96 : 1220;
      ua = "python-requests/2.32.3";
    } else {
      const heavy = rnd() < 0.4;
      ip = ips[Math.floor(Math.pow(rnd(), 1.6) * (ips.length - 5))];
      path = paths[Math.floor(rnd() * (heavy ? 6 : paths.length))];
      if (path.startsWith("/assets")) bytes = 40000 + Math.floor(rnd() * 90000);
      else if (path.startsWith("/api")) bytes = 500 + Math.floor(rnd() * 1500);
      else bytes = path === "/" ? 5200 : 9000 + Math.floor(rnd() * 16000);
      status = rnd() < 0.05 ? 304 : rnd() < 0.03 ? 301 : 200;
      ua = uas[Math.floor(rnd() * uas.length)];
    }
    lines.push(`${ip} - - [${stamp(t)}] "${method} ${path} HTTP/${rnd() < 0.7 ? "2.0" : "1.1"}" ${status} ${bytes} "-" "${ua}"`);
  }
  return lines.join("\n") + "\n";
}

function sampleFail2ban() {
  const rnd = mulberry32(77123);
  const now = Date.now();
  const jails = ["sshd", "nginx-botsearch", "postfix-sasl"];
  const attackers = ["203.0.113.9", "203.0.113.77", "198.51.100.23", "192.0.2.15", "192.0.2.88", "192.0.2.201", "198.51.100.7"];
  const out = [];
  const p = (n) => String(n).padStart(2, "0");
  const fmt = (ts) => {
    const d = new Date(ts);
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  };
  for (let i = 0; i < 140; i++) {
    const t = now - Math.floor(rnd() * 6 * 3600 * 1000);
    const jail = jails[Math.floor(rnd() * jails.length)];
    const ip = attackers[Math.floor(Math.pow(rnd(), 1.2) * attackers.length)];
    const kind = rnd();
    if (kind < 0.55) {
      out.push([t, `fail2ban.filter         [1749]: INFO    [${jail}] Found ${ip} - ${fmt(t)}`]);
    } else if (kind < 0.78) {
      out.push([t, `fail2ban.actions        [1749]: NOTICE  [${jail}] Ban ${ip}`]);
    } else {
      out.push([t, `fail2ban.actions        [1749]: NOTICE  [${jail}] Unban ${ip}`]);
    }
  }
  out.push([now - 3600e3, "fail2ban.server         [1749]: INFO    rollover performed on /var/log/fail2ban.log"]);
  out.sort((a, b) => a[0] - b[0]);
  const lines = out.map(([t, msg]) => `${fmt(t)},${String(Math.floor(rnd() * 999)).padStart(3, "0")} ${msg}`);
  return lines.join("\n") + "\n";
}

const SAMPLE_CERTS = `-----BEGIN CERTIFICATE-----
MIIBtzCCAV2gAwIBAgIUPZo6cEETJlnpukJ8TDQ0W1BKb8QwCgYIKoZIzj0EAwIw
MTEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuZGV2MRUwEwYDVQQKDAxFeGFtcGxlIExh
YnMwHhcNMjYxMjI2MTg0NzM5WhcNMjcwMTA2MTg0NzM5WjAxMRgwFgYDVQQDDA9h
cGkuZXhhbXBsZS5kZXYxFTATBgNVBAoMDEV4YW1wbGUgTGFiczBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABKsGlLOZZtFGtNyuzPmzwRmGeDDSN9ruxrFucO/HgqQe
rNDZexR04Y/N2J22ffcmjm/gy0tbncD4EtaA9hiol0ujUzBRMB0GA1UdDgQWBBQy
zlj+MtUDS1wpCNoGJ4uiAoarAzAfBgNVHSMEGDAWgBQyzlj+MtUDS1wpCNoGJ4ui
AoarAzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIGY1tZsp/Thu
XWnEpggDvJ+dklPBlhKrEtZ2SyQYSxJeAiEA0zdT29e3Zp9Oc8h3gsgfI3FaIXTi
GfScZQ19ZUSNcps=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBtzCCAV2gAwIBAgIUVmPIrPE0+BHptuBpGC8W//Ma7R4wCgYIKoZIzj0EAwIw
MTEYMBYGA1UEAwwPd3d3LmV4YW1wbGUuZGV2MRUwEwYDVQQKDAxFeGFtcGxlIExh
YnMwHhcNMjYxMjI2MTg0NzM5WhcNMjcwMzMxMTg0NzM5WjAxMRgwFgYDVQQDDA93
d3cuZXhhbXBsZS5kZXYxFTATBgNVBAoMDEV4YW1wbGUgTGFiczBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABFJ8Y0t346wHId+UjPvUPSvJyHydIGcSwpEuW9C6K0RL
TJCwzKtwDxaNpwdnxNkOPachWuaTQd1QmdGKI5rANuGjUzBRMB0GA1UdDgQWBBSW
hlIq50VimbPMHO4pHZT9r/H+ATAfBgNVHSMEGDAWgBSWhlIq50VimbPMHO4pHZT9
r/H+ATAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIHfr8uHbNyrZ
oof2cP80XkaeKLKXb8i1PcrJMOvIkqKGAiEA0lpzKDSClKKv3ax48DDLNX7vGsoo
QkGLF1/U+ymk1OA=
-----END CERTIFICATE-----
`;

function sampleCsv() {
  const rnd = mulberry32(4242);
  const products = ["Standing desk", "Ergonomic chair", "Desk mat", "Monitor arm", "Lamp", "Drawer unit", "Cable tray"];
  const countries = ["AR", "AR", "AR", "UY", "CL", "BR", "MX"];
  const rows = ["id,date,product,units,unit_price,country,notes"];
  for (let i = 1; i <= 64; i++) {
    const d = new Date(Date.UTC(2026, 9, 20) + i * 86400000 / 4);
    const prod = products[Math.floor(rnd() * products.length)];
    const units = 1 + Math.floor(rnd() * 6);
    const price = [199, 349, 29, 79, 45, 120, 18][products.indexOf(prod)] + Math.floor(rnd() * 6) * 10;
    const country = countries[Math.floor(rnd() * countries.length)];
    const notes = rnd() < 0.25 ? "" : (rnd() < 0.5 ? "gift wrap" : "express");
    rows.push(`${i},${d.toISOString().slice(0, 10)},"${prod}",${units},${price},${country},${notes}`);
  }
  return rows.join("\n") + "\n";
}

export function getSample(tool) {
  switch (tool) {
    case "access": return sampleAccess();
    case "fail2ban": return sampleFail2ban();
    case "certs": return SAMPLE_CERTS;
    case "csv": return sampleCsv();
    default: return "";
  }
}
