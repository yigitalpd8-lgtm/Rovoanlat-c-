
const API = "https://services.nvd.nist.gov/rest/json/cves/2.0";

let records = [];

function risk(score) {
  if (score >= 9) return ["KRİTİK", "high"];
  if (score >= 7) return ["YÜKSEK", "high"];
  if (score >= 4) return ["ORTA", "medium"];
  if (score > 0) return ["DÜŞÜK", "low"];
  return ["BELİRTİLMEMİŞ", ""];
}

function getScore(cve) {
  const metrics = cve.metrics || {};
  const list = [
    ...(metrics.cvssMetricV40 || []),
    ...(metrics.cvssMetricV31 || []),
    ...(metrics.cvssMetricV30 || []),
    ...(metrics.cvssMetricV2 || [])
  ];

  return list.length ? list[0].cvssData.baseScore || 0 : 0;
}

function description(cve) {
  const descriptions = cve.descriptions || [];
  return descriptions.find(x => x.lang === "tr")?.value ||
    descriptions.find(x => x.lang === "en")?.value ||
    "Açıklama bulunamadı.";
}

async function loadData() {
  const os = document.getElementById("os").value;
  const query = document.getElementById("query").value.trim();
  const btn = document.getElementById("search");
  const status = document.getElementById("status");
  const results = document.getElementById("results");

  btn.disabled = true;
  status.textContent = "Güvenlik kayıtları yükleniyor...";
  results.innerHTML = "";

  try {
    const params = new URLSearchParams({
      keywordSearch: query ? os + " " + query : os,
      resultsPerPage: "50",
      startIndex: "0"
    });

    const response = await fetch(API + "?" + params);

    if (!response.ok) throw new Error("HTTP " + response.status);

    const data = await response.json();
    records = data.vulnerabilities || [];

    document.getElementById("count").textContent = records.length;
    document.getElementById("critical").textContent =
      records.filter(x => getScore(x.cve) >= 9).length;

    status.textContent = records.length + " kayıt bulundu.";

    render();

  } catch (error) {
    status.textContent = "Veriler alınamadı. İnternet bağlantısını kontrol et.";
    console.error(error);
  } finally {
    btn.disabled = false;
  }
}

function render() {
  const results = document.getElementById("results");
  results.innerHTML = "";

  records.forEach((item, index) => {
    const cve = item.cve;
    const score = getScore(cve);
    const level = risk(score);

    const card = document.createElement("article");
    card.className = "card";

    const top = document.createElement("div");
    top.className = "cardtop";

    const code = document.createElement("span");
    code.className = "cve";
    code.textContent = cve.id;

    const badge = document.createElement("span");
    badge.className = "risk " + level[1];
    badge.textContent = level[0] + " · " + score;

    top.append(code, badge);

    const title = document.createElement("h3");
    const desc = description(cve);
    title.textContent = desc.length > 210
      ? desc.slice(0, 210) + "..."
      : desc;

    const date = document.createElement("p");
    date.textContent = "Yayınlanma: " +
      (cve.published || "Bilinmiyor").slice(0, 10);

    const detail = document.createElement("button");
    detail.className = "details";
    detail.textContent = "AYRINTILARI GÖR";
    detail.onclick = () => showDetails(index);

    card.append(top, title, date, detail);
    results.append(card);
  });
}

function showDetails(index) {
  const cve = records[index].cve;
  const score = getScore(cve);
  const level = risk(score);
  const content = document.getElementById("modalcontent");

  content.innerHTML = "";

  const title = document.createElement("h2");
  title.textContent = cve.id;

  const riskText = document.createElement("p");
  riskText.textContent = "Risk: " + level[0] + " · CVSS: " + score;

  const desc = document.createElement("div");
  desc.className = "modaltext";
  desc.textContent = description(cve);

  const published = document.createElement("p");
  published.textContent = "Yayınlanma: " + (cve.published || "Bilinmiyor");

  const updated = document.createElement("p");
  updated.textContent = "Son güncelleme: " + (cve.lastModified || "Bilinmiyor");

  content.append(title, riskText, desc, published, updated);
  document.getElementById("modal").style.display = "block";
}

function closeModal() {
  document.getElementById("modal").style.display = "none";
      }
                
