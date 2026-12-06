// Encrypts the guide's <body> with a passcode so the published page shows only a lock screen.
// Run: PASSCODE=xxxxxx node lock.mjs   -> writes dist/index.html (publish that as index.html).
// index.html stays the plain, editable source. PBKDF2-SHA256 (600k rounds) + AES-256-GCM, decrypted
// in the browser with WebCrypto. A short passcode only deters casual viewers: it can be guessed offline.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { webcrypto as C } from "node:crypto";

const pass = process.env.PASSCODE;
if (!pass) { console.error("set PASSCODE"); process.exit(1); }
const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const a = html.indexOf("<body>"), b = html.lastIndexOf("</body>");
if (a < 0 || b < 0) throw new Error("no <body>");
const head = html.slice(0, a), body = html.slice(a + 6, b);

const ITER = 600000;
const salt = C.getRandomValues(new Uint8Array(16)), iv = C.getRandomValues(new Uint8Array(12));
const base = await C.subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]);
const key = await C.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const ct = new Uint8Array(await C.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(body)));
const b64 = (u) => Buffer.from(u).toString("base64");

const lock = `<body>
<style>
#lk{min-height:100vh;display:grid;place-items:center;padding:24px 16px;background:#121517;color:#e9ecee;background-image:radial-gradient(circle,#262c31 2.2px,transparent 2.6px);background-size:25px 25px}
#lk form{width:min(380px,100%);display:grid;gap:12px}
#lk h1{font-size:clamp(28px,6vw,40px);margin:0}
#lk h1 span{color:#ff5257}
#lk p{margin:0;color:#c3cad0}
#lk input{font:600 20px/1 Archivo,system-ui,sans-serif;letter-spacing:.15em;text-transform:uppercase;padding:12px 14px;border-radius:10px;border:1px solid #4a5056;background:#1a1e21;color:#fff;min-height:48px;width:100%}
#lk input:focus-visible,#lk button:focus-visible{outline:3px solid #ffbf3c;outline-offset:2px}
#lk button{font:700 16px Archivo,system-ui,sans-serif;min-height:48px;border:0;border-radius:10px;background:#ff5257;color:#121517;cursor:pointer}
#lk button:disabled{opacity:.6}
#lk .err{color:#ffbf3c;min-height:1.4em;font-size:15px}
</style>
<main id="lk"><form id="lkf" autocomplete="off">
<h1>Atom Sensors <span>Field Guide</span></h1>
<p>This page is locked. Enter the passcode to open it.</p>
<label for="lkp" style="font-weight:600">Passcode</label>
<input id="lkp" type="password" inputmode="text" autocapitalize="characters" spellcheck="false" required>
<button id="lkb" type="submit">Unlock</button>
<div class="err" id="lke" role="status"></div>
</form></main>
<script>
{
const D={s:"${b64(salt)}",i:"${b64(iv)}",n:${ITER},c:"${b64(ct)}"};
const u=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function open(code){
  const k0=await crypto.subtle.importKey('raw',new TextEncoder().encode(code),'PBKDF2',false,['deriveKey']);
  const k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:u(D.s),iterations:D.n,hash:'SHA-256'},k0,{name:'AES-GCM',length:256},false,['decrypt']);
  return new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:u(D.i)},k,u(D.c)));
}
function mount(h){
  document.body.innerHTML=h;
  for(const old of [...document.body.querySelectorAll('script')]){
    const s=document.createElement('script');
    for(const at of old.attributes)s.setAttribute(at.name,at.value);
    s.text=old.textContent;old.replaceWith(s);
  }
  if(window.renderMathInElement&&window.renderMath)renderMath();
  if(location.hash){const t=document.getElementById(location.hash.slice(1));if(t)t.scrollIntoView()}
}
async function go(code,quiet){
  const b=document.getElementById('lkb'),e=document.getElementById('lke');
  b.disabled=true;e.textContent=quiet?'':'Checking…';
  try{const h=await open(code.trim().toUpperCase());try{sessionStorage.setItem('afg',code.trim().toUpperCase())}catch(x){}mount(h)}
  catch(x){b.disabled=false;e.textContent=quiet?'':'That passcode did not work.'}
}
document.getElementById('lkf').addEventListener('submit',ev=>{ev.preventDefault();go(document.getElementById('lkp').value,false)});
let saved=null;try{saved=sessionStorage.getItem('afg')}catch(x){}
if(saved)go(saved,true);else document.getElementById('lkp').focus();
}
</script>
</body>`;

mkdirSync(new URL("./dist/", import.meta.url), { recursive: true });
const out = head + lock + html.slice(b + 7);
writeFileSync(new URL("./dist/index.html", import.meta.url), out);
console.log("dist/index.html", out.length, "bytes; plaintext body present:", out.includes("Five papers that show"));
