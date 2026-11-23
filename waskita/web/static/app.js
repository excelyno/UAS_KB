// Pembaruan langsung: setiap elemen [data-live] diambil ulang dari URL-nya
// saat server mengirim event "update" lewat SSE (paling sering 1x per detik).
(() => {
  const regions = () => document.querySelectorAll("[data-live]");
  let pending = false;
  let last = 0;

  async function refresh() {
    pending = false;
    last = Date.now();
    for (const el of regions()) {
      try {
        const res = await fetch(el.dataset.live, { cache: "no-store" });
        if (res.ok) {
          const html = await res.text();
          if (html !== el.dataset.html) {
            // Bagian <details> yang sedang dibuka tetap terbuka setelah diperbarui.
            const open = [...el.querySelectorAll("details[open][data-key]")].map((d) => d.dataset.key);
            el.innerHTML = html;
            el.dataset.html = html;
            for (const key of open) {
              el.querySelector(`details[data-key="${CSS.escape(key)}"]`)?.setAttribute("open", "");
            }
          }
        }
      } catch (_) { /* server sedang restart; coba lagi pada event berikutnya */ }
    }
  }

  function schedule() {
    if (pending) return;
    pending = true;
    setTimeout(refresh, Math.max(0, 1000 - (Date.now() - last)));
  }

  if (regions().length && "EventSource" in window) {
    const es = new EventSource("/api/stream");
    es.addEventListener("update", schedule);
  }

  // Baris tabel yang bisa diklik.
  document.addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-href]");
    if (row && !e.target.closest("a, button")) location.href = row.dataset.href;

    const btn = e.target.closest("[data-copy]");
    if (btn) {
      const text = document.getElementById(btn.dataset.copy).innerText;
      navigator.clipboard?.writeText(text).then(() => {
        btn.textContent = "Tersalin";
        setTimeout(() => (btn.textContent = "Salin"), 1500);
      });
    }
  });
})();
