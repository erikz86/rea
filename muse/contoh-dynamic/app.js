// Sampel JS dynamic + data flow buatan sendiri (ground truth diketahui).
// Taint statis: fetch -> raw.json -> sanitize -> localStorage.setItem
//               dan -> innerHTML. Decoy `safe` TIDAK boleh terflag.
// Dynamic: node --cpu-prof di sandbox; unusedDead tidak pernah jalan.
function sanitize(s) { return String(s).trim().toUpperCase(); }
function transformData(x) { let s = 0; for (let i = 0; i < 300000; i++) s += (x + i) % 7; return s; }
function processData(x) { return transformData(x) + 100; }
function unusedDead(x) { return x - 999; }

async function loadAndRender(el, el2) {
  const raw = await fetch("/api/items/1");
  const parsed = await raw.json();
  const clean = sanitize(parsed.name);
  localStorage.setItem("item-name", clean);
  el.innerHTML = clean;
  const safe = "hello";
  el2.innerHTML = safe;
}

if (typeof document === "undefined") {
  // Jalur dynamic sandbox (node): fetch relatif gagal tanpa jaringan,
  // fungsi proses tetap jalan agar cpu-prof mencatatnya.
  console.log("result=" + processData(7));
}
