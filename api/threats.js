// api/threats.js
//
// Serverless function (Vercel) — bertindak sebagai perantara aman antara
// dashboard (browser) dan AbuseIPDB API.
//
// KENAPA INI PERLU ADA:
// AbuseIPDB tidak mengizinkan panggilan langsung dari browser (CORS
// sengaja dimatikan oleh mereka), dan API key tidak boleh ditaruh di kode
// frontend karena akan terlihat oleh siapa saja yang buka "view source".
// Function ini berjalan di server Vercel, menyimpan API key sebagai
// Environment Variable (ABUSEIPDB_API_KEY) yang tidak pernah terkirim ke
// browser pengunjung.
//
// CATATAN PENTING SOAL RATE LIMIT:
// Akun gratis AbuseIPDB hanya boleh memanggil endpoint /blacklist
// SEBANYAK 5 KALI PER HARI. Karena itu, function ini menyimpan hasil di
// cache memory selama CACHE_DURATION_MS, dan akan SELALU mengembalikan
// data dari cache jika masih segar -- alih-alih memanggil AbuseIPDB setiap
// kali ada pengunjung. Jangan menurunkan durasi cache di bawah ~2 jam
// kalau dashboard ini bisa diakses publik, supaya tidak melebihi limit.

let cache = {
  data: null,
  fetchedAt: 0,
};

const CACHE_DURATION_MS = 2 * 60 * 60 * 1000; // 2 jam

// Daftar koordinat negara (lon/lat) untuk plotting di peta dashboard.
// AbuseIPDB hanya memberi countryCode, jadi kita petakan sendiri di sini.
const COUNTRY_COORDS = {
  SG: { name: 'Singapore', lon: 103.8, lat: 1.35 },
  US: { name: 'United States', lon: -95, lat: 38 },
  DE: { name: 'Germany', lon: 10.4, lat: 51.2 },
  ID: { name: 'Indonesia', lon: 113.9, lat: -0.8 },
  CA: { name: 'Canada', lon: -106, lat: 56 },
  NL: { name: 'The Netherlands', lon: 5.3, lat: 52.1 },
  RU: { name: 'Russia', lon: 60, lat: 60 },
  CN: { name: 'China', lon: 104, lat: 35 },
  BR: { name: 'Brazil', lon: -51, lat: -10 },
  FR: { name: 'France', lon: 2.3, lat: 46.6 },
  JP: { name: 'Japan', lon: 138, lat: 36 },
  GB: { name: 'United Kingdom', lon: -2, lat: 54 },
  IN: { name: 'India', lon: 79, lat: 22 },
  KR: { name: 'South Korea', lon: 127.5, lat: 36 },
  VN: { name: 'Vietnam', lon: 108, lat: 16 },
  UA: { name: 'Ukraine', lon: 31.2, lat: 48.4 },
  PL: { name: 'Poland', lon: 19.1, lat: 51.9 },
  TR: { name: 'Turkey', lon: 35, lat: 39 },
  IR: { name: 'Iran', lon: 53.7, lat: 32.4 },
  TH: { name: 'Thailand', lon: 100.5, lat: 15 },
  HK: { name: 'Hong Kong', lon: 114.1, lat: 22.3 },
  TW: { name: 'Taiwan', lon: 121, lat: 23.7 },
  MX: { name: 'Mexico', lon: -102, lat: 23 },
  IT: { name: 'Italy', lon: 12.5, lat: 41.9 },
  ES: { name: 'Spain', lon: -3.7, lat: 40.4 },
  RO: { name: 'Romania', lon: 25, lat: 46 },
  EG: { name: 'Egypt', lon: 30.8, lat: 26.8 },
  AR: { name: 'Argentina', lon: -64, lat: -34 },
  ZA: { name: 'South Africa', lon: 24, lat: -29 },
  AU: { name: 'Australia', lon: 134, lat: -25 },
};

function countryInfo(code) {
  return COUNTRY_COORDS[code] || { name: code || 'Unknown', lon: 0, lat: 0 };
}

module.exports = async (req, res) => {
  // Izinkan dashboard memanggil endpoint ini (sesama domain Vercel, jadi
  // sebenarnya tidak wajib, tapi aman untuk ditambahkan).
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Content-Type', 'application/json');

  const now = Date.now();
  const cacheIsFresh = cache.data && (now - cache.fetchedAt) < CACHE_DURATION_MS;

  if (cacheIsFresh) {
    return res.status(200).json({
      source: 'cache',
      cachedAt: new Date(cache.fetchedAt).toISOString(),
      nextRefreshAt: new Date(cache.fetchedAt + CACHE_DURATION_MS).toISOString(),
      events: cache.data,
    });
  }

  const apiKey = process.env.ABUSEIPDB_API_KEY;

  if (!apiKey) {
    // Tidak ada key terpasang -> beri pesan jelas, jangan pura-pura jalan.
    return res.status(500).json({
      error: 'ABUSEIPDB_API_KEY belum diset di Environment Variables Vercel.',
      hint: 'Buka Project Settings -> Environment Variables di Vercel, tambahkan ABUSEIPDB_API_KEY.',
    });
  }

  try {
    const url = 'https://api.abuseipdb.com/api/v2/blacklist?confidenceMinimum=90&limit=100';
    const response = await fetch(url, {
      headers: {
        Key: apiKey,
        Accept: 'application/json',
      },
    });

    if (!response.ok) {
      const errBody = await response.text();
      return res.status(response.status).json({
        error: 'AbuseIPDB menolak permintaan.',
        status: response.status,
        detail: errBody,
      });
    }

    const json = await response.json();
    const rawList = json.data || [];

    // AbuseIPDB blacklist tidak menyertakan countryCode di tier gratis
    // tanpa parameter tambahan; field yang konsisten tersedia adalah
    // ipAddress, abuseConfidenceScore, lastReportedAt. Kita map seadanya;
    // jika countryCode tidak ada, tampilkan sebagai "Unknown".
    const events = rawList.map((item) => {
      const code = item.countryCode || null;
      const geo = countryInfo(code);
      return {
        countryCode: code || '??',
        countryName: geo.name,
        lon: geo.lon,
        lat: geo.lat,
        ip: item.ipAddress,
        abuseScore: item.abuseConfidenceScore,
        lastReportedAt: item.lastReportedAt,
      };
    });

    cache = { data: events, fetchedAt: now };

    return res.status(200).json({
      source: 'live',
      cachedAt: new Date(now).toISOString(),
      nextRefreshAt: new Date(now + CACHE_DURATION_MS).toISOString(),
      events,
    });
  } catch (err) {
    return res.status(500).json({
      error: 'Gagal menghubungi AbuseIPDB.',
      detail: String(err),
    });
  }
};
