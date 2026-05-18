const display = document.getElementById("display");
const rollBtn = document.getElementById("roll-btn");

fetch("/api/count")
  .then((r) => r.json())
  .then((d) => {
    rollBtn.textContent = `Roll Insult (1d${d.count})`;
  });
const customForm = document.getElementById("custom-form");
const customResult = document.getElementById("custom-result");
const searchForm = document.getElementById("search-form");
const searchResults = document.getElementById("search-results");

function showInsult(data) {
  display.innerHTML = `
    <p class="insult">"${data.insult}"</p>
    <p class="meta">${data.spell || "Vicious Mockery"} · ${data.damage || "2d4 psychic"} · ${data.save || "Wisdom"} save</p>
  `;
}

rollBtn.addEventListener("click", async () => {
  const res = await fetch("/api/insult");
  const data = await res.json();
  showInsult(data);
});

customForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const target = document.getElementById("target").value.trim();
  const url = target
    ? `/api/mock?target=${encodeURIComponent(target)}`
    : "/api/insult";
  const res = await fetch(url);
  if (target) {
    const html = await res.text();
    customResult.innerHTML = html;
  } else {
    const data = await res.json();
    customResult.innerHTML = `<p class="insult">"${data.insult}"</p>`;
  }
});

searchForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("query").value.trim();
  const res = await fetch(`/api/search?q=${encodeURIComponent(q)}`);
  const data = await res.json();
  searchResults.innerHTML = (data.results || [])
    .map((r) => `<li>#${r.id}: ${r.text}</li>`)
    .join("");
});
