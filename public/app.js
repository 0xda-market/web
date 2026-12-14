// The browser shell: who is signed in, then the reviewed webapp-core build
// served by this host under /core/<revision>/. Catalog and checkout UI are
// webapp-core's; this file only knows the session.
const status = document.querySelector("#status");
const SIGN_IN_ERRORS = {
  expired: "Запит на вхід застарів. Спробуйте ще раз.",
  declined: "Вхід скасовано.",
  unavailable: "Вхід зараз недоступний. Спробуйте пізніше.",
};

async function currentSession() {
  const response = await fetch("/auth/session", { credentials: "same-origin", cache: "no-store" });
  if (response.status === 401) return null;
  if (!response.ok) throw new Error(`session ${response.status}`);
  return (await response.json()).data;
}

async function webappCoreRevision() {
  const response = await fetch("/core/revision.txt", { cache: "no-store" });
  if (!response.ok) return null;
  const revision = (await response.text()).trim();
  return /^[a-f0-9]{40}$/.test(revision) ? revision : null;
}

async function main() {
  const error = new URLSearchParams(location.search).get("sign_in");
  const session = await currentSession();
  if (!session) {
    status.textContent = SIGN_IN_ERRORS[error] || "Увійдіть, щоб відкрити маркет.";
    document.querySelector("#actions").hidden = false;
    return;
  }
  const name = session.attributes.pub_dress || "акаунт aiaiaiai";
  status.textContent = `Ви увійшли як ${name}.`;
  document.querySelector("#sign-out").hidden = false;
  const revision = await webappCoreRevision();
  if (revision) document.documentElement.dataset.webappCore = revision;
}

main()
  .catch(() => { status.textContent = "Маркет зараз недоступний."; })
  .finally(() => document.querySelector("#app").removeAttribute("aria-busy"));
