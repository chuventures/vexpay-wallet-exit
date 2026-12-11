// UI of index.html. All the logic is in exit-core.js (shared with the CLI).
import * as x from "./exit-core.js";

const $ = (id) => document.getElementById(id);
const out = $("out");
const log = (msg, cls) => {
  const line = document.createElement("div");
  if (cls) line.className = cls;
  line.textContent = msg;
  out.append(line);
};
const link = (label, url) => {
  const a = document.createElement("a");
  a.href = url;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  a.textContent = label;
  const d = document.createElement("div");
  d.append(a);
  out.append(d);
};

function setCluster() {
  const c = $("cluster").value;
  $("rpc").value = x.RPCS[c];
  $("program").value = x.PROGRAMS[c] ?? "";
  $("program").placeholder = x.PROGRAMS[c] ? "" : "Se publica al lanzar";
  $("netbadge").hidden = c !== "devnet";
}
$("cluster").addEventListener("change", setCluster);
setCluster();

let found = null; // { signer, wallet }

async function signer() {
  const t = $("phrase").value.trim();
  if (!t) throw new Error("Escribe tus 12 palabras / Type your 12 words");
  // 12 words have spaces; a raw key doesn't
  return /\s/.test(t) && !t.startsWith("[") ? x.signerFromPhrase(t) : x.signerFromRawKey(t);
}

const sol = (l) => `${Number(l) / 1e9} SOL`;

$("find").addEventListener("click", async () => {
  out.textContent = "";
  $("send").disabled = true;
  found = null;
  $("send").classList.remove("primary");
  $("find").classList.add("primary");
  try {
    const s = await signer();
    const r = x.rpc($("rpc").value.trim());
    const program = $("program").value.trim();
    x.pk(program);
    log(`Clave de respaldo / backup key: ${s.address} (saldo ${sol(await r.balance(s.address))}, paga las comisiones)`);
    const wallets = $("wallet").value.trim() ? [$("wallet").value.trim()] : await x.findWallets(r, program, s.address);
    if (!wallets.length) throw new Error("Ninguna billetera VEX Pay tiene esta clave de respaldo / no wallet has this backup key");
    for (const w of wallets) {
      const st = await x.inspect(r, program, w, s.address);
      link(`Billetera / wallet ${w}`, x.explorer("address", w, $("cluster").value));
      log(`  clave de respaldo registrada: ${st.isOwner ? "sí" : "NO"}`, st.isOwner ? "" : "err");
      log(`  SOL: ${sol(st.lamports)} (se puede enviar ${sol(st.solOut)})`);
      for (const t of st.tokens) log(`  ${t.uiAmount} · mint ${t.mint}${t.state === "frozen" ? " (CONGELADO por el emisor)" : ""}`);
      if (!st.tokens.length) log("  sin tokens / no tokens");
    }
    if (wallets.length > 1) {
      log("Esta clave respalda varias billeteras: copia una en el campo «Billetera VEX Pay». / Several wallets: pick one.", "err");
      return;
    }
    found = { signer: s, wallet: wallets[0] };
    $("send").disabled = false;
    $("send").classList.add("primary");
    $("find").classList.remove("primary");
  } catch (e) {
    log(e.message, "err");
  }
});

$("send").addEventListener("click", async () => {
  if (!found) return;
  $("send").disabled = true;
  try {
    const to = $("to").value.trim();
    x.pk(to);
    const r = x.rpc($("rpc").value.trim());
    log(`Enviando todo a / sending everything to ${to} …`);
    const done = await x.exitAll(r, $("program").value.trim(), found.wallet, found.signer, to, { onStatus: (m) => log(`  ${m}`) });
    for (const d of done) link(`✓ ${d.what}`, x.explorer("tx", d.signature, $("cluster").value));
    log("Listo. Tu billetera VEX Pay quedó vacía. / Done.", "ok");
  } catch (e) {
    log(e.message, "err");
    $("send").disabled = false;
  }
});
