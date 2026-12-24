(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const content = $("view-content");
  const sessionRetryHint = "Retry the session check to load this view.";
  const titles = { history: "History", turn: "Turn & causal tree", proposals: "Proposals", deadletters: "Dead letters", deployments: "Deployments", cluster: "Cluster" };
  let token = "";
  let session = null;
  let sessionCheckFailed = false;
  let controller = null;
  let navGen = 0;
  let navRunning = 0;
  const pendingMutations = [];
  let authVersion = 0;
  let oidcEnabled = false;
  let expiryTimer;
  const renewal = $("renewal");
  let resumeFocus = "view-title";
  const warningMs = 5 * 60 * 1000;
  const oidcReasons = {
    not_configured: "OIDC has no admitted enabled profile.",
    profile_mismatch: "The startup OIDC profile differs from the admitted profile.",
    provider_unavailable: "The OIDC provider is unavailable.",
    configuration_pending: "An OIDC configuration change is pending.",
    restart_required: "The admitted OIDC listener settings require a restart."
  };

  function element(tag, text, attrs = {}) {
    const node = document.createElement(tag);
    if (text !== null && text !== undefined) node.textContent = String(text);
    for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, String(value));
    return node;
  }

  function prettyJson(value) {
    return JSON.stringify(value, (_, item) => typeof item === "bigint" ? JSON.rawJSON(item.toString()) : item, 2);
  }

  function text(value) {
    if (value === null || value === undefined) return "—";
    return typeof value === "object" ? prettyJson(value) : String(value);
  }

  function valueNode(value) {
    return element(typeof value === "object" && value !== null ? "pre" : "span", text(value));
  }

  function fields(values) {
    const list = element("dl");
    for (const [key, value] of Object.entries(values)) {
      list.append(element("dt", key.replaceAll("_", " ")));
      const description = element("dd");
      description.append(value instanceof Node ? value : valueNode(value));
      list.append(description);
    }
    return list;
  }

  function section(parent, title, id) {
    const node = element("section", null, id ? { id, "aria-labelledby": `${id}-title` } : {});
    node.append(heading(node, title));
    parent.append(node);
    return node;
  }

  function heading(node, title) {
    return element("h2", title, node.id ? { id: `${node.id}-title` } : {});
  }

  // Call before replacing children: a removed focused control returns here, a heading stays.
  function keepSectionFocus(node) {
    const focused = node.contains(document.activeElement);
    return () => {
      if (!focused) return;
      node.setAttribute("tabindex", "-1");
      node.focus();
    };
  }

  function table(parent, caption, columns, rows) {
    if (!rows.length) {
      parent.append(element("p", `${caption}: no entries.`));
      return;
    }
    const wrapper = element("div", null, { class: "table-scroll", tabindex: "0", role: "region", "aria-label": caption });
    const grid = element("table");
    grid.append(element("caption", caption));
    const head = element("tr");
    for (const [label] of columns) head.append(element("th", label, { scope: "col" }));
    const thead = element("thead");
    thead.append(head);
    grid.append(thead);
    const body = element("tbody");
    for (const row of rows) {
      const tr = element("tr");
      for (const [, read] of columns) {
        const td = element("td");
        const value = read(row);
        td.append(value instanceof Node ? value : valueNode(value));
        tr.append(td);
      }
      body.append(tr);
    }
    grid.append(body);
    wrapper.append(grid);
    parent.append(wrapper);
  }

  // A page after the last one, which a list that changed between pages can
  // still give (#1362): the rows on screen stay, without the control that
  // asked for more, and a note says that nothing follows them.
  function noFurther(node, control, caption) {
    const restore = keepSectionFocus(node);
    $(control)?.remove();
    node.append(element("p", `${caption}: no further entries.`));
    restore();
  }

  function button(label, action, attrs = {}) {
    const control = element("button", label, { type: "button", ...attrs });
    control.addEventListener("click", () => perform(() => action(control)));
    return control;
  }

  function raw(parent, label, value) {
    const detail = element("details");
    detail.append(element("summary", label), element("pre", prettyJson(value)));
    parent.append(detail);
  }

  function turnLink(id) {
    return id ? element("a", id, { href: `#turn/${encodeURIComponent(id)}`, "data-testid": "turn-open" }) : element("span", "—");
  }

  // `link` is the diff's turnLink, which leaves a fork turn the session
  // cannot read as text (renderDiff).
  function turnPair(item, link) {
    const node = element("div");
    node.append(element("span", "Production: "), link(item.turn_prod), element("br"), element("span", "Fork: "), link(item.turn_fork));
    return node;
  }

  function turnArrow(item, link) {
    const node = element("span");
    node.append(link(item.turn_prod), " → ", link(item.turn_fork));
    return node;
  }

  const policyActions = { allow: "Allow", require_approval: "Approval required", deny: "Deny" };
  const policyAction = (name) => policyActions[name] || text(name);

  // A policy evaluation as its outcome and the rules that fired; null while running.
  function policySummary(policy) {
    if (!policy) return text(policy);
    const names = (policy.fired || []).map((rule) => rule.name);
    return names.length ? `${policyAction(policy.outcome)}: ${names.join(", ")}` : policyAction(policy.outcome);
  }

  // The same with each rule's action, the reason of the floor in code, and
  // the rules that could not be evaluated, which count as fired.
  function policyDetail(policy) {
    if (!policy) return text(policy);
    const node = element("div", (policy.fired || []).length ? policyAction(policy.outcome) : `${policyAction(policy.outcome)}: no rule fired.`);
    const list = element("ul");
    for (const rule of policy.fired || []) list.append(element("li", `${rule.name} → ${policyAction(rule.action)}${rule.reason ? `: ${rule.reason}` : ""}`));
    for (const failure of policy.errors || []) list.append(element("li", `${failure.name} could not be evaluated, which counts as firing: ${failure.message}`));
    if (list.children.length) node.append(list);
    return node;
  }

  // Items that changed the same way form one group, in the order the diff
  // lists them: the change, how many and the first of them, with each
  // item's full card behind a disclosure (#1002). `change` lists the parts
  // of what changed and not the values, so one change across many inputs
  // is one group; the heading names the first six parts and, when there
  // are more, the disclosure all of them. `total` is how many the list
  // stands for; a list without one holds at most the 200 items a diff lists.
  function changeGroups(parent, items, total, { one, many, change, firstLabel, first, card }) {
    if (total > items.length) notice(parent, `The diff lists ${items.length} ${many}, not all of them. The counts above cover every one; the groups below count only the listed ones.`);
    if (total === undefined && items.length >= 200) notice(parent, `The diff lists at most 200 ${many}, so there may be more than the groups below count.`);
    const groups = new Map();
    for (const item of items) {
      const parts = change(item);
      const key = JSON.stringify(parts);
      if (!groups.has(key)) groups.set(key, { parts, members: [] });
      groups.get(key).members.push(item);
    }
    for (const { parts, members } of groups.values()) {
      const label = (parts.length > 6 ? [...parts.slice(0, 6), `and ${parts.length - 6} more`] : parts).join(" · ");
      const count = members.length === 1 ? `1 ${one}` : `${members.length} ${many}`;
      const firsts = element("p", `${firstLabel}: `);
      members.slice(0, 3).forEach((item, n) => firsts.append(n ? "; " : "", first(item)));
      const cards = element("details");
      cards.append(element("summary", members.length === 1 ? `Show the ${one}` : `Show the ${count}`));
      if (parts.length > 6) cards.append(element("p", `The whole change: ${parts.join(" · ")}`));
      for (const item of members) cards.append(card(item));
      const group = element("div", null, { class: "change-group" });
      group.append(element("h3", `${count}: ${label}`), firsts, cards);
      parent.append(group);
    }
  }

  function has(scope) {
    return Boolean(session?.authenticated && (session.scopes.includes(scope) || session.scopes.includes("admin")));
  }

  function notice(parent, message) {
    parent.append(element("p", message, { class: "notice" }));
  }

  function report(error, status = error.view ? `Could not load ${error.view}.` : "Operation failed. See the error above.", focus = true) {
    if (error.name === "AbortError") return;
    const box = $("error");
    box.textContent = error.message || "The operation failed.";
    box.hidden = false;
    if (focus) box.focus();
    $("status").textContent = status;
  }

  async function perform(action, status) {
    try { await action(); } catch (error) { report(error, status); }
    revealMutations();
  }

  function clearAuth({ keepStatus = false } = {}) {
    authVersion += 1;
    token = "";
    session = null;
    resumeFocus = "view-title";
    $("bearer-token").value = "";
    clearLogoutReason();
    $("error").textContent = "";
    $("error").hidden = true;
    if (!keepStatus) $("status").textContent = "";
    controller?.abort();
    content.replaceChildren();
    content.setAttribute("aria-busy", "false");
    updateAuth();
  }

  // A 403 clears the session only when the credential itself was refused.
  function sessionFailure(status, code) {
    if (status === 401) return true;
    return status === 403 && (code === "SCOPE_MISSING" || code === "UNAUTHENTICATED");
  }

  async function request(path, { method = "GET", body, signal = controller?.signal, bearer = token, reviver = undefined } = {}) {
    // An auth failure clears only the sign-in this request was sent with (#1364).
    const version = authVersion;
    const headers = { Accept: "application/json" };
    if (bearer) headers.Authorization = `Bearer ${bearer}`;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      if (!bearer) {
        if (!session?.csrf_token) throw new Error("A current cookie session with a CSRF token is required. Sign in again.");
        headers["X-Kronik-CSRF"] = session.csrf_token;
      }
    }
    let response;
    try {
      response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: bearer ? "omit" : "same-origin", cache: "no-store", redirect: "error", signal });
    } catch (error) {
      if (error.name === "AbortError") throw error;
      // fetch rejects alike for a refused connection and for a socket closed
      // while the answer was pending: `unanswered` lets a real mutation say so (#1909).
      throw Object.assign(new Error("The API could not be reached. Check the connection and try again."), { unanswered: "the API did not answer" });
    }
    let data = null;
    if (response.status !== 204) {
      try {
        data = response.ok && reviver ? JSON.parse(await response.text(), reviver) : await response.json();
      } catch (cause) {
        if (signal?.aborted) throw new DOMException("Request cancelled", "AbortError");
        if (cause.name === "NotSupportedError") throw cause;
        // No code to read: a 401 or 403 here is an auth failure.
        if ((response.status === 401 || response.status === 403) && version === authVersion) clearAuth();
        const error = new Error(`The API returned an invalid JSON response (HTTP ${response.status}).`);
        if (response.ok) error.unanswered = `its answer (HTTP ${response.status}) could not be read`;
        else error.headers = response.headers;
        throw error;
      }
    }
    if (signal?.aborted) throw new DOMException("Request cancelled", "AbortError");
    if (!response.ok) {
      const failure = data?.error;
      const lines = [failure?.code || `HTTP ${response.status}`, failure?.message || "The API rejected the request.", failure?.hint];
      if (failure?.docs) lines.push(`docs: ${failure.docs}`);
      if (sessionFailure(response.status, failure?.code) && version === authVersion) clearAuth();
      // The stable code too, for a view that acts on one answer (#1187).
      const error = new Error(lines.filter(Boolean).join("\n"));
      error.code = failure?.code;
      error.headers = response.headers;
      throw error;
    }
    return data;
  }

  // Only navigation metadata goes to login, never an arbitrary fragment,
  // form contents or a URL. The daemon checks the same allowlist.
  function updateLoginLinks() {
    const view = location.hash.slice(1).replace(/%3a/gi, ":");
    const [, route, id] = /^(turn|deadletters)\/(.+)$/.exec(view) || [];
    const known = Object.hasOwn(titles, view) || /^proposals\/p-[0-9a-f]{12}$/.test(view)
      || validMainTurn(id) || (route === "turn" && validForkTurn(id));
    const href = known ? `/v1/auth/login?view=${encodeURIComponent(view)}` : "/v1/auth/login";
    $("login-link").href = href;
    $("sign-in-again").href = href;
    $("renewal-restart").href = href;
  }

  // The provider can give us less than five minutes to start with. Recheck
  // the absolute deadline when a background tab resumes, without stealing
  // focus, submitting a form or clearing the view on the browser's clock.
  function updateSessionWarning() {
    clearTimeout(expiryTimer);
    const expires = session?.expires_at_ms;
    let message = "";
    let canExtend = false;
    if (!token && oidcEnabled && session?.authenticated && Number.isFinite(expires)) {
      const remaining = expires - Date.now();
      if (remaining > warningMs) {
        expiryTimer = setTimeout(updateSessionWarning, remaining - warningMs);
      } else {
        message = remaining > 0 ? `Your session expires at ${new Date(expires).toLocaleTimeString()}.` : "Your session has expired.";
        canExtend = remaining > 0 && Boolean(session.principal && session.csrf_token);
        message += canExtend ? " To keep your work, sign in with the same account and return here." : " Sign in again to continue. Typed reasons will be cleared.";
        if (remaining > 0) expiryTimer = setTimeout(updateSessionWarning, remaining);
      }
    }
    $("extend-session").hidden = !canExtend;
    $("sign-in-again").hidden = !message || canExtend;
    if ($("session-alert").textContent !== message) $("session-alert").textContent = message;
  }

  function updateAuth() {
    renewal.close();
    updateSessionWarning();
    $("renewal-result").textContent = "";
    const authenticated = Boolean(session?.authenticated);
    $("login-link").hidden = !oidcEnabled && !sessionCheckFailed;
    $("session-retry-form").hidden = !sessionCheckFailed;
    $("logout-form").hidden = !authenticated;
    const oidcStatus = oidcEnabled ? "" : ` ${oidcReasons[session?.oidc_reason] || "OIDC is unavailable."}`;
    if (sessionCheckFailed) {
      $("session-status").textContent = "Session check failed. Retry below or sign in if OIDC is available.";
    } else if (!authenticated) {
      $("session-status").textContent = `Not signed in. ${oidcEnabled ? "Use OIDC or a bearer token" : "Use a bearer token"} to read data.${oidcStatus}`;
    } else {
      $("session-status").textContent = `${token ? "Bearer token" : session.principal ? `OIDC: ${session.principal}` : "Authenticated session"}. Scopes: ${session.scopes.join(", ") || "none"}.${session.expires_at_ms ? ` Expires: ${new Date(session.expires_at_ms).toLocaleString()}.` : ""}${oidcStatus}`;
    }
  }

  async function checkSession({ bearer = "", renewing = false } = {}) {
    const version = authVersion;
    const data = await request("/v1/auth/session", { signal: null, bearer });
    if (version !== authVersion) return false;
    if (typeof data?.authenticated !== "boolean" || !Array.isArray(data.scopes)) {
      throw new Error("The API returned an invalid session response.");
    }
    if (renewing) {
      if (!data.authenticated || typeof data.csrf_token !== "string" || !data.csrf_token || !Number.isFinite(data.expires_at_ms)
          || data.principal !== session.principal || data.scopes.length !== session.scopes.length
          || !session.scopes.every((scope) => data.scopes.includes(scope))) {
        clearAuth();
        throw new Error("Your session ended or your account or permissions changed. Work cleared. Reload to check your current session.");
      }
      if (data.csrf_token !== session.csrf_token) authVersion += 1;
    } else if (bearer) {
      if (!data.authenticated) throw new Error("The bearer token was not authenticated.");
      authVersion += 1;
      token = bearer;
      $("bearer-token").value = "";
      clearLogoutReason();
    }
    session = data;
    sessionCheckFailed = false;
    oidcEnabled = data.oidc_enabled;
    updateAuth();
    return true;
  }

  $("extend-session").addEventListener("click", () => {
    $("renewal-status").textContent = "";
    renewal.showModal();
    window.open("/v1/auth/login", "_blank", "noopener,noreferrer");
  });
  const resume = $("resume-session");
  renewal.addEventListener("cancel", (event) => {
    event.preventDefault();
    resume.click();
  });
  resume.addEventListener("click", async () => {
    if (resume.hasAttribute("aria-disabled")) return;
    const previousExpiry = session.expires_at_ms;
    resume.setAttribute("aria-disabled", "true");
    $("renewal-status").textContent = "Checking session…";
    try {
      if (!await checkSession({ renewing: true })) return;
      $("renewal-result").textContent = session.expires_at_ms > previousExpiry
        ? `Session extended until ${new Date(session.expires_at_ms).toLocaleTimeString()}.` : "Session not extended. Check the expiry time before continuing.";
      ($(resumeFocus) || $("view-title")).focus();
    } catch (error) {
      if (renewal.open) $("renewal-status").textContent = `${error.message} Choose Continue here to retry.`;
      else report(error);
    } finally {
      resume.removeAttribute("aria-disabled");
    }
  });

  function bindReason(input, submit) {
    const error = element("span", null, { id: `${input.id}-error`, class: "reason-error", "aria-live": "polite" });
    input.after(error);
    input.addEventListener("invalid", (event) => {
      event.preventDefault();
      validateReason(input);
    });
    input.addEventListener("input", () => {
      resumeFocus = input.id;
      if (error.textContent) validateReason(input, false);
    });
    input.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" || event.isComposing) return;
      event.preventDefault();
      submit.focus();
    });
  }

  function clearReasonError(input) {
    input.removeAttribute("aria-invalid");
    input.removeAttribute("aria-describedby");
    $(`${input.id}-error`).textContent = "";
  }

  function clearLogoutReason() {
    logoutReason.value = "";
    clearReasonError(logoutReason);
  }

  function validateReason(input, focus = true) {
    let problem;
    if (!input.value.trim()) problem = "cannot be blank.";
    else if (new TextEncoder().encode(input.value).length > 4096) problem = "must be at most 4096 UTF-8 bytes.";
    else {
      if (input.hasAttribute("aria-invalid")) clearReasonError(input);
      return true;
    }
    const error = $(`${input.id}-error`);
    const message = `${input.labels[0].textContent} ${problem}`;
    if (error.textContent !== message) error.textContent = message;
    input.setAttribute("aria-invalid", "true");
    input.setAttribute("aria-describedby", error.id);
    if (focus) input.focus();
    return false;
  }

  function revealMutations() {
    if (!pendingMutations.length || navRunning !== 0) return;
    const box = $("error");
    const line = $("status");
    let status = !box.hidden || line.textContent.endsWith("loaded.") ? line.textContent : "";
    let message = "";
    for (const outcome of pendingMutations) {
      status += (status ? " " : "") + outcome.status;
      if (outcome.error) message += (message ? "\n" : "") + outcome.error.message;
    }
    pendingMutations.length = 0;
    line.textContent = status;
    if (!message) return;
    if (box.hidden) {
      box.textContent = message;
      box.hidden = false;
      box.focus();
    } else box.append("\n", message);
  }

  function keepMutation(outcome) {
    pendingMutations.push(outcome);
    if (navRunning === 0) revealMutations();
  }

  function lostAnswer(label, refresh, why) {
    const note = `${label} may have been sent. ${refresh}`;
    return {
      note,
      status: `${note} See the error above.`,
      error: new Error(`${label} may have been sent: ${why}, so the server may have made the change. ${refresh}`),
    };
  }

  function receiptValue(key, value, context) {
    if (key !== "epoch" && key !== "lsn" && key !== "verified_through_lsn") return value;
    if (typeof value !== "number" || !context?.source) return value;
    if (!/^\d{1,20}$/.test(context.source)) return null;
    if (Number.isSafeInteger(value)) return value;
    return "rawJSON" in JSON ? BigInt(context.source) : null;
  }

  function validU64(value, minimum) {
    return (Number.isSafeInteger(value) || typeof value === "bigint") && value >= minimum && value < 2n ** 64n;
  }

  function validMainTurn(id) {
    if (typeof id !== "string") return false;
    const turn = /^main:(?:([1-9]\d{0,9}):)?([1-9]\d{0,19})$/.exec(id);
    return turn !== null && (turn[1] === undefined || Number(turn[1]) < 2 ** 32) && validU64(BigInt(turn[2]), 1);
  }

  function validForkTurn(id) {
    const [, shard, turn] = /^[fpv]-[0-9a-f]{12}:(?:(0|[1-9]\d{0,9}):)?(.+)$/.exec(id) || [];
    if (!turn || (shard !== undefined && Number(shard) >= 2 ** 32)) return false;
    if (/^[1-9]\d{0,19}$/.test(turn)) return validU64(BigInt(turn), 1);
    const [, rootShard, root, index] = /^r(?:(0|[1-9]\d{0,9})-)?([1-9]\d{0,19})\.(0|[1-9]\d{0,19})$/.exec(turn) || [];
    if (!root || (shard === undefined) !== (rootShard === undefined)) return false;
    return (rootShard === undefined || Number(rootShard) < 2 ** 32)
      && validU64(BigInt(root), 1) && validU64(BigInt(index), 0);
  }

  // `options.fields` joins the request body. `options.onError(error)` sees
  // the refusal of a real request while its form is still on the page, before
  // the error is shown, and `options.refresh` says which view to refresh when
  // a real request gets no answer. A real request that succeeds leaves the
  // form done: its button stays disabled, so another Enter cannot send it
  // again (#1721), and `options.done` replaces the scope note to say why.
  // `onSuccess(data, away)` runs after a real request succeeds, also when its
  // form has left the page meanwhile (`away`), so the page can still show what
  // the change made stale (#1722).
  function mutation(parent, name, label, scope, path, description, onSuccess, realLabel, options) {
    const detachedLabel = options.detachedLabel || label;
    const area = section(parent, label, `${name}-section`);
    area.className = "mutation";
    const title = area.firstElementChild;
    title.setAttribute("tabindex", "-1");
    const warning = element("p", description, { id: `${name}-effect` });
    area.append(warning);
    const form = element("form", null, { id: `${name}-form` });
    const reason = element("input", null, { id: `${name}-reason`, required: "", maxlength: "4096", autocomplete: "off" });
    const dry = element("input", null, { id: `${name}-dry-run`, type: "checkbox" });
    dry.checked = true;
    const check = element("label", null, { class: "check" });
    check.append(dry, document.createTextNode("Dry run (validate without changing anything)"));
    const submit = element("button", label, { id: `${name}-button`, type: "submit", "aria-describedby": `${name}-effect ${name}-scope` });
    const allowed = has(scope);
    let completed = false;
    let retired = false;
    let dryRunStatus;
    submit.disabled = !allowed;
    const explanation = element("p", allowed ? `Requires ${scope} scope. Every real change records your reason and caller identity.` : `Disabled: missing ${scope} scope (or admin).`, { id: `${name}-scope` });
    function nameButton() {
      submit.textContent = realLabel && !dry.checked ? realLabel : label;
    }
    nameButton();
    dry.addEventListener("change", nameButton);
    const kind = { approve: "approval", promote: "promotion", resend: "resend" }[name];
    form.append(element("label", `Reason for ${kind}`, { for: reason.id }), reason, check, submit);
    bindReason(reason, submit);
    area.append(explanation, form);
    const result = element("div", null, { id: `${name}-result` });
    area.append(result);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (submit.disabled || !form.isConnected) return;
      if (!validateReason(reason)) return;
      perform(async () => {
        if (!has(scope)) throw new Error(`Missing ${scope} scope.`);
        const body = { reason: reason.value, dry_run: dry.checked, ...options.fields };
        if (document.activeElement === submit) title.focus();
        submit.disabled = true;
        $("error").hidden = true;
        $("status").textContent = "Working…";
        if (body.dry_run) dryRunStatus = $("status").firstChild;
        else options.onStart?.();
        let lost;
        result.setAttribute("aria-busy", "true");
        result.replaceChildren();
        try {
          // The view signal aborts on Refresh. A real POST must finish: the server may already have accepted it.
          const data = await request(path, { method: "POST", body, signal: body.dry_run ? controller?.signal : null, reviver: options.reviver });
          if (body.dry_run && retired) return;
          if (data?.dry_run !== body.dry_run || !options.validReceipt(data)) {
            throw Object.assign(new Error(`The API returned an invalid ${kind} receipt.`), { unanswered: `the API did not return a valid ${kind} receipt` });
          }
          if (!body.dry_run && !form.isConnected) {
            const status = `${detachedLabel} completed.`;
            keepMutation({ status });
            // A failure to update the view is reported as its own, not as this request's.
            if (onSuccess) await perform(() => onSuccess(data, true), status);
            return;
          }
          result.append(element("h3", body.dry_run ? "Dry run result — nothing changed" : `${label} result`, { tabindex: "-1" }));
          result.append(fields(data));
          if (name === "resend" && !body.dry_run) result.append(turnLink(data.turn_id));
          $("status").textContent = body.dry_run ? `${label} dry run completed. Nothing changed.` : `${label} completed.`;
          if (!body.dry_run) {
            completed = true;
            explanation.textContent = options.done;
            if (onSuccess) await perform(() => onSuccess(data), `${label} completed.`);
          }
        } catch (error) {
          if (body.dry_run && retired) return;
          const action = form.isConnected ? label : detachedLabel;
          if (!body.dry_run && options.onReplyError && error.headers) {
            const turnId = error.headers.get("Kronik-Turn-Id");
            if (validMainTurn(turnId)) {
              completed = true;
              const status = `${action} completed as ${turnId}. Reply unavailable.`;
              if (form.isConnected) report(error, status);
              else keepMutation({ status, error });
              options.onReplyError(turnId);
              return;
            }
            if (turnId !== null) error.unanswered = "the API returned an invalid resend turn ID";
            else if (error.headers.get("Kronik-Resend-Outcome") === "unknown") error.unanswered = "the reply from the remote shard was lost";
          }
          // A real request without an answer may have changed production, so
          // its form is not offered again until the view is refreshed: a
          // second resend would repeat its effects. A dry run changed nothing
          // and keeps its retry (#1909).
          if (!body.dry_run && error.unanswered) {
            completed = true;
            const refresh = form.isConnected ? options.refresh : options.detachedRefresh ?? options.refresh;
            lost = lostAnswer(action, refresh, error.unanswered);
            if (form.isConnected) {
              report(lost.error);
              $("status").textContent = lost.status;
              explanation.textContent = lost.note;
            } else keepMutation(lost);
            return;
          }
          if (!body.dry_run && !form.isConnected) {
            const failure = `${action} failed.`;
            const detail = name === "resend" ? error : new Error(`${failure}\n${error.message}`);
            keepMutation({ status: `${failure} See the error above.`, error: detail });
            return;
          }
          if (!body.dry_run && options.onError) await options.onError(error);
          throw error;
        } finally {
          if (!body.dry_run) options.onFinish?.(lost?.note, !form.isConnected);
          dryRunStatus = null;
          submit.disabled = completed || !has(scope);
          result.setAttribute("aria-busy", "false");
        }
        if (document.activeElement === title || document.activeElement === document.body) {
          (submit.disabled ? result.firstChild : submit).focus();
        }
      });
    });
    return () => {
      retired = true;
      dryRunStatus?.remove();
    };
  }

  async function historyView(signal) {
    const form = element("form", null, { id: "actor-filter" });
    const input = element("input", null, {
      id: "actor-kind", autocomplete: "off", autocapitalize: "none", spellcheck: "false",
      pattern: "[a-z][a-z0-9\\-]{0,62}(/[^\\/].*)?", title: "Enter a kind such as cart or an actor such as cart/u-4821.",
    });
    const submit = element("button", "Filter actors", { type: "submit" });
    input.addEventListener("input", () => { submit.textContent = input.value.includes("/") ? "Open history" : "Filter actors"; });
    form.append(element("label", "Actor kind or kind/key", { for: input.id }), input, submit);
    content.append(form);
    const actors = section(content, "Actors", "actors");
    const selected = section(content, "Actor history", "actor-history");
    selected.append(element("p", "Select an actor to read its turns."));
    let selection = 0;
    // What the section shows with no load in flight. A failed load puts it
    // back (#1913), never the placeholder of a load another replaced.
    let shown = [...selected.childNodes];
    // The failure the section's latest load reported, which a later load that succeeds ends.
    let failure = "";
    // What the status line said before a load said the turns are loading, for a filter that ends the load.
    let statusBefore = "";
    let loads = 0;
    async function loadActor(control, actor, before) {
      const current = ++selection;
      // A load in flight replaced the line already: what it said before that one is kept.
      if (selected.getAttribute("aria-busy") !== "true") statusBefore = $("status").textContent;
      const title = heading(selected, `Actor history: ${actor.kind}/${actor.key}`);
      selected.replaceChildren(title);
      const expectedFocus = control.isConnected ? control : document.body;
      selected.append(element("p", "Loading turns…"));
      selected.setAttribute("aria-busy", "true");
      $("status").textContent = "Loading turns…";
      const query = new URLSearchParams({ limit: "50" });
      if (before !== undefined) query.set("before", before);
      // fetch removes whole dot segments, even %2E and %2E%2E. History
      // accepts an encoded slash prefix for just these two keys (#1723).
      const key = actor.key === "." || actor.key === ".." ? `%2F${actor.key}` : encodeURIComponent(actor.key);
      // A load a newer one replaced neither fills the section nor reports its failure (#1720).
      // The latest one that fails puts back what the section showed, with a retry of its page (#1913).
      const data = await request(`/v1/actors/${encodeURIComponent(actor.kind)}/${key}/history?${query}`, { signal }).catch((error) => {
        if (current !== selection) return;
        selected.replaceChildren(...shown);
        notice(selected, `Could not load ${before === undefined ? "the turns" : "older turns"} of ${actor.kind}/${actor.key}.`);
        selected.append(button("Retry loading turns", (control) => loadActor(control, actor, before), { id: "history-retry" }));
        selected.setAttribute("aria-busy", "false");
        failure = error.message;
        throw error;
      });
      if (current !== selection) return;
      selected.setAttribute("aria-busy", "false");
      const noOlderTurns = before !== undefined && !data.turns.length;
      if (noOlderTurns) {
        selected.replaceChildren(...shown);
        noFurther(selected, "history-next", "Turns (newest first)");
      } else {
        selected.replaceChildren(title);
        if ("schema_version" in actor) selected.append(fields({ schema_version: actor.schema_version, turns: actor.turns, sql: actor.sql }));
        table(selected, "Turns (newest first)", [
          ["Turn", (turn) => turnLink(turn.turn_id)], ["LSN / logical time (ms)", (turn) => `${turn.lsn} / ${turn.logical_time_ms}`],
          ["Input", (turn) => `${turn.input.type}: ${turn.input.summary}`], ["Outcome", (turn) => turn.outcome],
          ["Writes / SQL changes / fuel", (turn) => `${turn.writes.length} / ${turn.sql_changes} / ${turn.fuel_used}`], ["Effects", (turn) => turn.effects],
        ], data.turns);
        if (before !== undefined) selected.append(button("Newest turns", (control) => loadActor(control, actor), { id: "history-newest" }));
        if (data.next !== null && data.next !== undefined) selected.append(button("Older turns", (control) => loadActor(control, actor, data.next), { id: "history-next" }));
      }
      shown = [...selected.childNodes];
      selected.setAttribute("tabindex", "-1");
      if (document.activeElement === expectedFocus) selected.focus();
      // A load that succeeds ends the failure of the load before it, and only that one: an error of something else stays on screen, as one that says a mutation may have been sent.
      if (failure && failure === $("error").textContent) {
        $("error").hidden = true;
        $("error").textContent = "";
      }
      failure = "";
      $("status").textContent = noOlderTurns ? "No further turns." : `Loaded ${data.turns.length} turns.`;
    }
    // Only the latest load fills the list or reports a failure: a filter, Next and First can be in flight together (#1364, #1720).
    // `filter` is the kind the page is loaded with. Next and First keep it: an edit of the field waits for Filter (#1724).
    async function loadActors(filter, after) {
      const current = ++loads;
      const query = new URLSearchParams({ limit: "50" });
      if (filter) query.set("kind", filter);
      if (after) query.set("after", after);
      actors.setAttribute("aria-busy", "true");
      const data = await request(`/v1/actors?${query}`, { signal }).catch((error) => {
        if (current !== loads) return;
        actors.setAttribute("aria-busy", "false");
        throw error;
      });
      if (current !== loads) return;
      actors.setAttribute("aria-busy", "false");
      const end = after && !data.actors.length;
      $("status").textContent = end ? "No further actors." : `Loaded ${data.actors.length} actors.`;
      if (end) return noFurther(actors, "actors-next", "Actors in kind/key order");
      const restore = keepSectionFocus(actors);
      actors.replaceChildren(heading(actors, "Actors"));
      table(actors, "Actors in kind/key order", [
        ["Actor", (actor) => button(`${actor.kind}/${actor.key}`, (control) => loadActor(control, actor), { "data-testid": "actor-open" })],
        ["Schema", (actor) => actor.schema_version], ["Turns", (actor) => actor.turns], ["Last turn", (actor) => turnLink(actor.last_turn_id)],
      ], data.actors);
      if (after) actors.append(button("First actors", () => loadActors(filter), { id: "actors-first" }));
      if (data.next) actors.append(button("Next actors", () => loadActors(filter, data.next), { id: "actors-next" }));
      restore();
    }
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      shown = [heading(selected, "Actor history"), element("p", "Select an actor to read its turns.")];
      const slash = input.value.indexOf("/");
      if (slash !== -1) {
        const actor = { kind: input.value.slice(0, slash), key: input.value.slice(slash + 1) };
        return perform(() => loadActor(document.activeElement, actor));
      }
      // A filter closes the open actor, and its load in flight no longer fills the section (#1623).
      // Next and First keep it.
      selection += 1;
      selected.replaceChildren(...shown);
      selected.setAttribute("aria-busy", "false");
      // A load the filter ended left the line saying the turns are loading: back to what it said before.
      if ($("status").textContent === "Loading turns…") $("status").textContent = statusBefore;
      perform(() => loadActors(input.value));
    });
    await loadActors();
  }

  function traceTree(nodes, level = 1) {
    const list = element("ul");
    for (const node of nodes) {
      const item = element("li", `Level ${level} · `);
      item.append(turnLink(node.turn_id), document.createTextNode(` · ${node.actor} · ${node.input.type}: ${node.input.summary} · ${text(node.outcome.kind)}${node.outcome.error_code ? ` (${node.outcome.error_code})` : ""}${node.outcome.message ? ` — ${node.outcome.message}` : ""}`));
      if (node.children.length) item.append(traceTree(node.children, level + 1));
      list.append(item);
    }
    return list;
  }

  async function turnView(id, signal) {
    const form = element("form", null, { id: "turn-form" });
    const input = element("input", null, { id: "turn-id", required: "", autocomplete: "off" });
    input.value = id || "";
    form.append(element("label", "Turn ID", { for: input.id }), input, element("button", "Open turn", { type: "submit" }));
    form.addEventListener("submit", (event) => { event.preventDefault(); open("turn", input.value); });
    content.append(form);
    if (!id) { notice(content, "Choose a turn from actor history or enter a turn ID."); return; }
    const turn = await request(`/v1/turns/${encodeURIComponent(id)}`, { signal });
    const detail = section(content, `Turn ${turn.turn_id}`, "turn-detail");
    detail.append(fields({ actor: turn.actor, lsn: turn.lsn, logical_time_ms: turn.logical_time_ms, code_hash: turn.code_hash, engine_version: turn.engine_version, config_epoch: turn.config_epoch, schema_version: turn.schema_version, fuel_used: turn.fuel_used, memory_peak_bytes: turn.memory_peak_bytes, causal_id: turn.causal_id, outcome: turn.outcome }));
    raw(detail, "Input and output", { input: turn.input, output: turn.output });
    table(detail, "Effects", [ ["Ordinal", (effect) => effect.ordinal], ["Kind / target", (effect) => `${effect.kind} / ${effect.target}`], ["Status / delivery", (effect) => `${effect.status} / ${text(effect.delivery)}`], ["Request", (effect) => effect.request], ["Grounding / simulator", (effect) => `${text(effect.grounding)} / ${text(effect.simulator)}`], ["Error / remedy", (effect) => [effect.error, effect.hint].filter(Boolean).join("\n") ] ], turn.effects);
    raw(detail, "State, SQL, messages and timers", { writes: turn.writes, sql_schema: turn.sql_schema, sql_changes: turn.sql_changes, messages: turn.messages, timers: turn.timers, compensations: turn.compensations });
    raw(detail, "Full turn JSON", turn);
    const trace = await request(`/v1/turns/${encodeURIComponent(id)}/trace`, { signal });
    const tree = section(content, "Causal tree", "causal-tree");
    tree.className = "causal-tree";
    tree.append(fields({ actor: trace.actor, root: trace.root }));
    const ancestors = element("ol");
    for (const ancestor of trace.ancestors) {
      const item = element("li");
      item.append(turnLink(ancestor.turn_id), document.createTextNode(` · ${ancestor.input.summary} · ${text(ancestor.outcome.kind)}`));
      ancestors.append(item);
    }
    tree.append(element("h3", "Ancestors (root to parent)"));
    if (trace.ancestors.length) tree.append(ancestors); else tree.append(element("p", "No retained ancestors."));
    tree.append(element("h3", "Selected turn and descendants"), traceTree([{ turn_id: trace.turn.turn_id, actor: trace.actor, input: trace.turn.input, outcome: trace.turn.outcome, children: trace.descendants }]));
    const bounds = {
      descendants: "This turn caused more than 1,000 turns: the tree shows the first 1,000.",
      turns: "This causal tree has more turns than a trace reads: it shows the 2,000 nearest this turn in the log and the root input, without the ancestors and descendants beyond them.",
    };
    for (const bound of trace.truncated_by || []) notice(tree, bounds[bound]);
  }

  function comparisons(parent, title, items, name) {
    const cell = (value, nullIsValue) => value === null && !nullIsValue ? null : element("pre", prettyJson(value));
    table(parent, title, [
      ["Change", name],
      ["Production", (row) => cell(row.prod, row.op === "replace" || row.op === "remove")],
      ["Fork", (row) => cell(row.fork, row.op === "replace" || row.op === "add")],
    ], items);
  }

  // Grouped by actor kind and the keys and tables that changed, as the
  // brief's summary reads "billing/* key invoice.total".
  function stateChanges(area, entries, [one, many], total) {
    if (!entries.length) area.append(element("p", "No state differences."));
    changeGroups(area, entries, total, {
      one, many, firstLabel: `First ${many}`,
      change: (entry) => [
        `${entry.actor.split("/")[0]}/*`,
        ...entry.keys.map((row) => `${row.op} key ${row.key}`),
        ...[...new Set(entry.sql.map((row) => `${row.op} ${row.table}`))].sort(),
        ...[...new Set((entry.blobs || []).map((row) => `blob ${row.op} in ${row.prod ? "production" : "fork"} only`))].sort(),
      ],
      first: (entry) => entry.root_lsn === undefined ? entry.actor : `${entry.actor} at root LSN ${entry.root_lsn}`,
      card: (entry) => {
        const actor = element("article");
        actor.append(element("h4", entry.actor));
        if (entry.root_lsn !== undefined) actor.append(element("p", `Root LSN: ${entry.root_lsn}`));
        comparisons(actor, "Key-value changes", entry.keys, (row) => `${row.op}: ${row.key}`);
        comparisons(actor, "SQL row changes", entry.sql, (row) => `${row.op}: ${row.table} · primary key ${text(row.pk)}`);
        if (entry.blobs?.length) comparisons(actor, "Blob hold changes", entry.blobs, (row) => `${row.op}: ${row.hash} (${row.size} bytes)`);
        return actor;
      },
    });
  }

  // A path segment that is a number is mostly a list index, and a list's
  // entries change alike, so /items/3/price is /items/*/price.
  const anyIndex = (path) => path.replace(/\/\d+(?=\/|$)/g, "/*");

  // What changed in a response, without the values, with anyIndex's paths;
  // the body's changes are sorted, as the diff lists them in the order of
  // the entries.
  function responseChange(response) {
    const { prod, fork } = response.status;
    const parts = [response.route, prod === fork ? `status ${text(prod)}` : `status ${text(prod)} → ${text(fork)}`];
    for (const header of response.headers) parts.push(`header ${header.name} ${header.prod === null ? "added" : header.fork === null ? "removed" : "changed"}`);
    return [...parts, ...[...new Set(response.body.map((row) => `body ${row.op} ${anyIndex(row.path) || "(whole body)"}`))].sort()];
  }

  // What changed in a root input's frames (M24 §7.5), without the values
  // or the connections: the input, the open's answer, and each operation's
  // change and kind with, for a changed one, what in it changed. An added
  // or removed operation's data is all of it, so it is left out, and it is
  // send-now on its one side. Data paths are anyIndex's; the operations are
  // sorted, as one change shifts every operation after it.
  function frameChange(item) {
    const parts = [item.input];
    if (item.open) parts.push(`open ${item.open.prod} → ${item.open.fork}`);
    const mode = (sendNow) => sendNow ? "send-now" : "buffered";
    const operations = new Set();
    for (const frame of item.frames) {
      const { prod, fork } = frame.kind;
      const now = !frame.send_now ? "" : frame.change !== "changed" || frame.send_now.prod === frame.send_now.fork ? " (send-now)" : ` (${mode(frame.send_now.prod)} → ${mode(frame.send_now.fork)})`;
      const operation = `${frame.change} ${prod === fork || frame.change !== "changed" ? prod ?? fork : `${prod} → ${fork}`}${now}`;
      if (frame.change !== "changed") { operations.add(operation); continue; }
      const what = [...new Set(frame.data.map((row) => `${row.op} ${anyIndex(row.path) || "(whole data)"}`))].sort();
      if (frame.event) what.unshift("event and id fields");
      if (frame.code) what.unshift(`code ${text(frame.code.prod)} → ${text(frame.code.fork)}`);
      operations.add(what.length ? `${operation}: ${what.join(", ")}` : operation);
    }
    return [...parts, ...[...operations].sort()];
  }

  // One per line: a connection id is long, and joined they squeeze the
  // other columns.
  function connectionList(ids) {
    const list = element("ul");
    for (const id of ids) list.append(element("li", id));
    return list;
  }

  // A frame operation's kind on one side, as frameChange names it.
  function frameSide(frame, side) {
    return frame.kind[side] && frame.send_now?.[side] ? `${frame.kind[side]} (send-now)` : frame.kind[side];
  }

  function diffValue(_key, value, context) {
    if (typeof value !== "number" || Math.abs(value) <= Number.MAX_SAFE_INTEGER) return value;
    if (!context?.source || !JSON.rawJSON) {
      throw new DOMException("This browser cannot display large integers exactly. Update your browser to review this diff.", "NotSupportedError");
    }
    return /^-?\d+$/.test(context.source) ? BigInt(context.source) : value;
  }

  function coverageLsn(lsn, cluster) {
    return cluster ? `Shard 0: ${lsn}` : lsn;
  }

  function replayWindows(parent, caption, cluster) {
    const area = element("div", null, { class: "replay-windows" });
    table(area, caption, [
      ["Shard", (row) => row.shard], ["Fork LSN", (row) => row.fork_lsn],
      ["Target LSN", (row) => row.to_lsn], ["Verified through LSN", (row) => row.verified_through_lsn],
    ], cluster.windows);
    if (cluster.start_shortened) notice(area, "Replay start shortened for retention or consistency.");
    if (cluster.end_shortened) notice(area, "Replay end shortened for consistency.");
    parent.append(area);
  }

  function renderDiff(parent, diff) {
    // A turn of a fork with personal data needs pii:read, and its refusal,
    // SCOPE_MISSING, clears the session: without the scope, the fork's turn
    // ids are text, not links (#1361).
    const fork = `${diff.fork}:`;
    const link = has("pii:read") || diff.options?.no_pii ? turnLink : (id) => (id?.startsWith(fork) ? element("span", id) : turnLink(id));
    const summary = section(parent, "Diff summary", "diff-summary");
    const cluster = diff.base?.cluster;
    if (cluster) replayWindows(summary, "Replay coverage by shard", cluster);
    const mode = diff.options?.mode;
    const overview = { replay_mode: mode, ...diff.summary };
    if (cluster || diff.base?.shards) overview.verified_through_lsn = `Shard 0: ${diff.summary.verified_through_lsn}`;
    summary.append(fields(overview));
    raw(summary, "Replay base, code and options", { base: diff.base, code: diff.code, options: diff.options });
    if (diff.kinds?.length) raw(summary, "Per-kind summaries", diff.kinds);
    const grounding = section(parent, "Grounding per target", "diff-grounding");
    table(grounding, "External target grounding", [
      ["Kind / target", (row) => `${row.kind}: ${row.method} ${row.host}${row.route}`], ["Exact", (row) => row.exact], ["Approximate", (row) => row.approximate], ["Synthetic", (row) => row.synthetic], ["Synthetic by", (row) => row.synthetic_by], ["Live", (row) => row.live], ["Forked", (row) => row.forked], ["Confidence", (row) => row.confidence],
    ], diff.grounding);
    const responses = section(parent, "Responses", "diff-responses");
    responses.append(fields({ changed: diff.responses.changed, unchanged: diff.responses.unchanged }));
    changeGroups(responses, diff.responses.items, diff.responses.changed, {
      one: "response", many: "responses", change: responseChange, firstLabel: "First turns", first: (item) => turnArrow(item, link),
      card: (response) => {
        const article = element("article");
        article.append(element("h4", `${response.route} · root ${response.root_lsn}`), turnPair(response, link), fields({ production_status: response.status.prod, fork_status: response.status.fork }));
        comparisons(article, "Changed response headers", response.headers, (row) => row.name);
        comparisons(article, "Response body operations", response.body, (row) => `${row.op} ${row.path || "(whole body)"}`);
        return article;
      },
    });
    // Absent when the window has no connection input and no turn sent a
    // frame (ADR 0116); after the responses, as in the Markdown diff.
    if (diff.frames) {
      const { inputs, sent, send_now: now } = diff.frames;
      const frames = section(parent, "Frames", "diff-frames");
      frames.append(fields({ changed: diff.frames.changed, unchanged: diff.frames.unchanged, skipped: diff.frames.skipped, open_inputs: inputs.open, frame_inputs: inputs.frame, close_inputs: inputs.close,
        sent_in_production: sent.prod, sent_in_the_fork: sent.fork, "send-now_answers_recorded": now.recorded, "send-now_answers_modeled": now.modeled }));
      changeGroups(frames, diff.frames.items, diff.frames.changed, {
        one: "input", many: "inputs", change: frameChange, firstLabel: "First turns", first: (item) => turnArrow(item, link),
        card: (item) => {
          const article = element("article");
          article.append(element("h4", `${item.input} · root ${item.root_lsn}`), turnPair(item, link));
          if (item.open) article.append(fields({ production_open: item.open.prod, fork_open: item.open.fork }));
          table(article, "Changed operations", [["Operation", (frame) => frame.index], ["Change", (frame) => frame.change], ["Production", (frame) => frameSide(frame, "prod")], ["Fork", (frame) => frameSide(frame, "fork")], ["Targets", (frame) => frame.targets], ["First connections", (frame) => connectionList(frame.connections)]], item.frames);
          comparisons(article, "Changed frame contents", item.frames.flatMap((frame) => [
            ...(frame.event ? [{ name: `operation ${frame.index}: event and id fields`, ...frame.event }] : []),
            ...(frame.code ? [{ name: `operation ${frame.index}: close code`, ...frame.code }] : []),
            ...frame.data.map((row) => ({ ...row, name: `operation ${frame.index}: ${row.op} ${row.path || "(whole data)"}` })),
          ]), (row) => row.name);
          return article;
        },
      });
    }
    const effects = section(parent, "Effects", "diff-effects");
    effects.append(fields({ added: diff.effects.added, removed: diff.effects.removed, changed: diff.effects.changed }));
    const effectCount = BigInt(diff.effects.added) + BigInt(diff.effects.removed) + BigInt(diff.effects.changed);
    changeGroups(effects, diff.effects.items, effectCount, {
      one: "effect", many: "effects", firstLabel: "First turns", first: (item) => turnArrow(item, link),
      // An added or removed effect lists every field it has, so only a
      // changed one's fields say what changed.
      change: (effect) => [`${effect.change}: ${effect.kind} ${effect.method} ${effect.host}${effect.route}`, `grounding ${effect.grounding}${effect.simulator ? ` (${effect.simulator})` : ""}`, ...(effect.change === "changed" ? effect.fields.map((row) => `field ${row.field}`) : [])],
      card: (effect) => {
        const article = element("article");
        article.append(element("h4", `${effect.change}: ${effect.kind} ${effect.method} ${effect.host}${effect.route}`), turnPair(effect, link), fields({ grounding: effect.grounding, simulator: effect.simulator }));
        comparisons(article, "Changed effect fields", effect.fields, (row) => row.field);
        return article;
      },
    });
    // One entry per actor a root input's tree changed, at most 200; the
    // continuous state lists every actor whose final state differs.
    const isolated = section(parent, "State — isolated replay");
    if (mode === "isolated" || mode === "both") {
      stateChanges(isolated, diff.state.isolated, ["state change", "state changes"]);
    } else {
      notice(isolated, "Not run.");
    }
    const continuous = section(parent, "State — continuous replay");
    const cumulative = section(parent, "Cumulative drift", "diff-cumulative");
    if (mode === "continuous" || mode === "both") {
      stateChanges(continuous, diff.state.continuous, ["actor", "actors"], diff.state.continuous.length);
      cumulative.append(fields({ actors_changed: diff.cumulative.actors_changed }));
      stateChanges(section(cumulative, "Cumulative actor changes"), diff.cumulative.items, ["actor", "actors"], diff.cumulative.actors_changed);
    } else {
      notice(continuous, "Not run.");
      notice(cumulative, "Not measured without continuous replay.");
    }
    const causes = section(parent, "Causes", "diff-causes");
    table(causes, "Origins and consequences by input", [["Kind", (row) => row.kind], ["Input", (row) => row.input], ["Origins", (row) => row.origins], ["Consequences", (row) => row.consequences], ["Root inputs", (row) => row.root_inputs], ["Sample turns", (row) => sampleLinks(row.samples, link)]], diff.causes);
    const errors = section(parent, "Errors", "diff-errors");
    errors.append(fields({ introduced: diff.errors.introduced, fixed: diff.errors.fixed, new_orphans: diff.errors.new_orphans, outcome_unknown: diff.errors.outcome_unknown }));
    table(errors, "Error details", [["Change", (row) => row.kind], ["Error code", (row) => row.error_code], ["Message", (row) => row.message], ["Input", (row) => row.input], ["Turns", (row) => turnPair(row, link)]], diff.errors.items);
    const resources = section(parent, "Resources", "diff-resources");
    table(resources, "Matched-turn resource percentiles", [["Resource", (row) => row.name], ["Production p50 / p95 / p99", (row) => `${row.value.prod.p50} / ${row.value.prod.p95} / ${row.value.prod.p99}`], ["Fork p50 / p95 / p99", (row) => `${row.value.fork.p50} / ${row.value.fork.p95} / ${row.value.fork.p99}`], ["p99 relative change", (row) => row.change]], [ { name: "Fuel", value: diff.resources.fuel, change: diff.resources.fuel_p99_change }, { name: "Memory (bytes)", value: diff.resources.memory, change: diff.resources.memory_p99_change } ]);
    // One row per category; the turn ids wrap, a category lists up to 20
    // and the groups above already link each change's first turns (#1066).
    const samples = section(parent, "Sample turns", "diff-samples");
    samples.append(fields(Object.fromEntries(Object.entries(diff.samples).map(([category, entries]) => [category, sampleLinks(entries, link)]))));
    if (diff.irreversible) {
      const irreversible = section(parent, "Irreversible effects", "diff-irreversible");
      notice(irreversible, "These external effects cannot be undone by restoring actor state.");
      irreversible.append(fields({ count: diff.irreversible.count }));
      table(irreversible, "Irreversible effect details", [["Production turn", (row) => turnLink(row.turn_prod)], ["Target", (row) => `${row.kind}: ${row.method} ${row.host}${row.route}`], ["Status", (row) => row.status], ["Delivery", (row) => row.delivery], ["Idempotency key", (row) => row.idempotency_key]], diff.irreversible.items);
    }
    raw(parent, "Full diff JSON (server redactions preserved)", diff);
  }

  // Bare turn ids flow on wrapping lines; a preview request, with its route
  // and outcome, keeps a line of its own.
  function sampleLinks(entries, link) {
    const list = element("ul", null, (entries || []).every((entry) => typeof entry === "string") ? { class: "turn-links" } : {});
    for (const entry of entries || []) {
      const item = element("li");
      if (typeof entry === "string") item.append(link(entry));
      else item.append(link(entry.turn), document.createTextNode(` · ${entry.method} ${entry.route} · ${entry.status} · ${entry.outcome}`));
      list.append(item);
    }
    if (!list.children.length) return element("span", "No samples.");
    return list;
  }

  const finalProposalNotices = {
    promoted: "This proposal has already been promoted.",
    stale: "This proposal is stale. Create a new proposal against the current deployment.",
    rejected: "Policy rejected this proposal. Review the rules above before proposing again.",
  };

  async function proposalView(id, signal) {
    if (!id) {
      const data = await request("/v1/proposals", { signal, reviver: diffValue });
      table(content, "Proposals", [["Proposal", (proposal) => element("a", proposal.id, { href: `#proposals/${encodeURIComponent(proposal.id)}`, "data-testid": "proposal-open" })], ["Status", (proposal) => proposal.status], ["Kinds", (proposal) => proposal.kinds.map((kind) => kind.kind).join(", ")], ["Verified through LSN", (proposal) => coverageLsn(proposal.verified_through_lsn, proposal.cluster)], ["Policy", (proposal) => policySummary(proposal.policy)]], data.proposals);
      return;
    }
    const proposal = await request(`/v1/proposals/${encodeURIComponent(id)}`, { signal, reviver: diffValue });
    const detail = section(content, `Proposal ${proposal.id}`, "proposal-detail");
    detail.append(fields({
      status: proposal.status, fork: proposal.fork, fork_lsn: coverageLsn(proposal.fork_lsn, proposal.cluster),
      verified_through_lsn: coverageLsn(proposal.verified_through_lsn, proposal.cluster), diff_hash: proposal.diff_hash,
      kinds: proposal.kinds, unchanged: proposal.unchanged, policy: policyDetail(proposal.policy),
    }));
    for (const warning of proposal.warnings || []) notice(detail, warning);
    if (proposal.progress) detail.append(fields({ progress: proposal.progress }));
    if (proposal.error) detail.append(fields({ error: proposal.error }));
    if (proposal.rebase) raw(detail, "Rollback via replay", proposal.rebase);
    if (proposal.approval_requests?.length) {
      for (const item of proposal.approval_requests) {
        const article = element("article");
        article.append(element("h3", item.pending ? "Pending approval request" : "Answered approval request"), fields({
          requested_by: item.token_id, request_lsn: coverageLsn(item.lsn, proposal.cluster), reason: element("pre", item.reason),
        }));
        detail.append(article);
      }
      raw(detail, "Approval requests (JSON)", proposal.approval_requests);
    }
    const approvals = proposal.approvals || [];
    function approvedThrough(approval) {
      if (proposal.cluster && !approval.cluster) return `Shard 0: ${approval.verified_through_lsn}. Per-shard coverage unavailable.`;
      return coverageLsn(approval.verified_through_lsn, approval.cluster);
    }
    table(detail, "Completed approvals", [["Authenticated principal", (approval) => approval.token_id], ["Historical verified OIDC identity (pii:read)", (approval) => approval.verified_identity || "Not disclosed or not recorded"], ["Reason", (approval) => approval.reason], ["Diff hash", (approval) => approval.diff_hash], ["Verified through LSN", approvedThrough], ["Approval LSN", (approval) => approval.lsn], ["Time", (approval) => new Date(approval.wall_time_ms).toLocaleString()]], approvals);
    for (const approval of approvals) {
      if (approval.cluster) replayWindows(detail, `Replay coverage for approval at LSN ${approval.lsn}`, approval.cluster);
    }
    if (!has("pii:read")) notice(detail, "No pii:read scope: values are displayed exactly as redacted by the server. Redacted does not mean verified.");
    // A running or failed proposal has no diff to approve or promote, and
    // the daemon refuses both: neither form is offered (#1624).
    if (proposal.status === "running" || proposal.status === "failed") {
      if (proposal.cluster) replayWindows(detail, "Replay coverage by shard", proposal.cluster);
      notice(content, proposal.status === "running" ? "Replay is running. Refresh to read progress and the completed diff. Promotion is not available until replay finishes." : "Replay failed. Read the recorded error; no completed diff is available. Promotion is not available.");
      return;
    }
    const closed = Object.hasOwn(finalProposalNotices, proposal.status);
    if (closed) notice(content, finalProposalNotices[proposal.status]);
    const diff = await request(`/v1/proposals/${encodeURIComponent(id)}/diff`, { signal, reviver: diffValue });
    renderDiff(content, diff);
    if (closed) return;

    const refresh = "Refresh this proposal to see its status.";
    const detachedRefresh = `Refresh proposal ${id} to see its status.`;
    const approved = approvals.some((approval) => approval.diff_hash === proposal.diff_hash);
    const outcome = proposal.policy?.outcome;
    if (outcome === "require_approval" && !approved) {
      // An approval is for the diff this page rendered (#1187). The proposal
      // that names it is read before the diff, so the name cannot belong to a
      // later diff: refused then, and the page reloads to the current one.
      const coverage = proposal.cluster ? "each shard's verified-through LSN shown in the diff summary" : "the verified-through LSN";
      mutation(content, "approve", "Approve proposal", "approve", `/v1/proposals/${encodeURIComponent(id)}/approve`, `Approval binds the diff hash on this page and ${coverage} to your authenticated principal. When the proposal's diff has changed since this page loaded, the approval is refused and the proposal is reloaded. Verified OIDC issuer and subject are stored encrypted and revealed only with pii:read.`, undefined, `Approve ${proposal.id}: record my approval`, {
        detachedLabel: `Approve proposal ${id}`,
        fields: { diff_hash: proposal.diff_hash },
        done: "Your approval of this diff has been recorded.",
        refresh,
        detachedRefresh,
        reviver: receiptValue,
        validReceipt({ approval, dry_run }) {
          return approval?.proposal_id === id && proposal.id === id
            && typeof approval.diff_hash === "string" && approval.diff_hash.length > 0 && approval.diff_hash === proposal.diff_hash
            && validU64(approval.verified_through_lsn, 0) && approval.verified_through_lsn === proposal.verified_through_lsn
            && (dry_run ? approval.lsn === 0 : validU64(approval.lsn, 1));
        },
        onError: (error) => { if (error.code === "APPROVAL_DIFF_MISMATCH") return reloadProposal(); },
      });
    } else if (proposal.rebase && outcome === "allow" && !approved) {
      notice(content, "Rollback via replay requires approval even when policy allows it. Review the diff and use kronik approve with --diff-hash before promoting.");
    }
    mutation(content, "promote", "Promote proposal", "promote", `/v1/proposals/${encodeURIComponent(id)}/promote`, "Promotion catches up to main and atomically switches code. The server enforces policy, approval and freshness; a real promotion changes production.", undefined, `Promote ${proposal.id}: production will change`, {
      detachedLabel: `Promote proposal ${id}`,
      done: "This proposal has been promoted.",
      refresh,
      detachedRefresh,
      reviver: receiptValue,
      validReceipt({ deployment, dry_run }) {
        const minimum = dry_run ? 0 : 1;
        return validU64(deployment?.epoch, minimum) && validU64(deployment?.lsn, minimum);
      },
      onError: (error) => { if (["APPROVAL_REQUIRED", "POLICY_DENIED", "PROPOSAL_STALE"].includes(error.code)) return reloadProposal(); },
    });
    notice(content, "Refresh this proposal after a real mutation to read its current status and any catch-up diff changes.");
  }

  async function reloadProposal() {
    const typed = ["approve", "promote"].map((name) => [`${name}-reason`, $(`${name}-reason`)?.value ?? ""]);
    try {
      await navigate();
    } catch {
      notice(content, "This proposal could not be reloaded. Refresh this view to see its current status and diff.");
    }
    for (const [field, value] of typed) if (value && $(field)) $(field).value = value;
  }

  const resends = new Map();
  const turnOutcomes = ["committed", "rejected", "failed", "trap", "fuel_exhausted", "memory_limit", "effect_outcome_unknown"];
  let updateResend = null;

  async function deadlettersView(requestedId, signal) {
    const view = navGen;
    const listing = section(content, "Dead letters", "deadletter-list");
    const selected = section(content, "Resend", "deadletter-detail");
    selected.setAttribute("tabindex", "-1");
    let selectedLetter = null;
    const recorded = new Map();
    function resentLink(letter) {
      const link = turnLink(letter.resent_as || recorded.get(letter.id));
      link.id = `resent-${letter.id}`;
      return link;
    }
    let retireDryRun;
    let loads = 0;
    function page(cursor) {
      const query = new URLSearchParams({ limit: "50", ...cursor });
      return request(`/v1/dead-letters?${query}`, { signal });
    }
    async function seek(id) {
      try {
        const data = await page({ from: id });
        if (data.dead_letters[0]?.id === id) return data;
      } catch (error) {
        if (error.code !== "BAD_REQUEST" && error.code !== "TURN_NOT_FOUND") throw error;
      }
    }
    // Only the latest load fills the list, selects from it or reports a
    // failure: an older page would undo a resend's reload (#1364, #1720).
    async function load(after, quiet) {
      const current = ++loads;
      listing.setAttribute("aria-busy", "true");
      let data, match;
      try {
        if (requestedId) {
          data = await seek(requestedId);
          if (current !== loads) return;
          match = data?.dead_letters[0];
        }
        if (!data) data = await page(after ? { after } : {});
      } catch (error) {
        if (current !== loads) return;
        throw error;
      } finally {
        if (current === loads) listing.setAttribute("aria-busy", "false");
      }
      if (current !== loads) return;
      const end = after && !data.dead_letters.length;
      if (!quiet) $("status").textContent = end ? "No further dead letters." : `Loaded ${data.dead_letters.length} dead letters.`;
      if (end) return noFurther(listing, "deadletters-next", "Failed inputs and uncertain outcomes");
      if (resends.size) {
        for (const { id, resent_as } of data.dead_letters) {
          const attempt = resends.get(id);
          if (attempt?.uncertainAt && attempt.uncertainAt < view && (resent_as === null || resent_as)) resends.delete(id);
        }
      }
      const restore = keepSectionFocus(listing);
      listing.replaceChildren(heading(listing, "Dead letters"));
      table(listing, "Failed inputs and uncertain outcomes", [["ID", (letter) => button(letter.id, () => choose(letter), { "data-testid": "deadletter-open" })], ["Actor", (letter) => letter.actor], ["Input", (letter) => `${letter.input.type}: ${letter.input.summary}`], ["Error", (letter) => `${letter.error_code}: ${letter.message}`], ["Resent as", resentLink]], data.dead_letters);
      if (after || match) listing.append(button("First dead letters", () => load(), { id: "deadletters-first" }));
      if (data.next) listing.append(button("Next dead letters", () => load(data.next), { id: "deadletters-next" }));
      restore();
      if (!requestedId) return;
      const id = requestedId;
      requestedId = null;
      if (match) return select(match, document.activeElement === document.body);
      selected.replaceChildren(heading(selected, `Dead letter ${id} not found`));
      notice(selected, "Check the link or choose a dead letter from the list." + (data.next ? " Use Next dead letters to see more." : ""));
      if (document.activeElement === document.body || document.activeElement === $("view-title")) selected.focus();
      else return "Dead letter not found. First page loaded.";
    }
    function choose(letter) {
      const hash = `#deadletters/${encodeURIComponent(letter.id)}`;
      if (location.hash !== hash) {
        history.pushState(null, "", hash);
        updateLoginLinks();
      }
      select(letter);
    }
    function select(letter, focus = true) {
      retireDryRun?.();
      retireDryRun = null;
      if (recorded.has(letter.id)) letter.resent_as = recorded.get(letter.id);
      selectedLetter = letter;
      setTitle("deadletters", letter.id);
      selected.replaceChildren(heading(selected, `Dead letter ${letter.id}`), fields(letter));
      if (letter.resent_as) {
        selected.append(element("p", "Already resent as "), turnLink(letter.resent_as));
      } else if (resends.has(letter.id)) {
        notice(selected, resends.get(letter.id).note);
      } else {
        const description = letter.error_code === "EFFECT_OUTCOME_UNKNOWN"
          ? "Check the target system before resending. The external effect may already have happened. Resend only if you confirm it did not happen."
          : "Resend the original input as a new root input. A real resend may perform production effects.";
        retireDryRun = mutation(selected, "resend", "Resend dead letter", "operate", `/v1/dead-letters/${encodeURIComponent(letter.id)}/resend`, description, async (data, away) => {
          letter.resent_as = data.turn_id;
          await updateResend(letter, { replaceForm: away, reload: true });
        }, `Resend ${letter.id}: production effects may run`, {
          detachedLabel: `Resend dead letter ${letter.id}`,
          done: "This input has been resent. Select its new turn to inspect the outcome.",
          refresh: "Refresh the Dead letters view to see whether the letter is marked resent.",
          validReceipt({ dry_run, turn_id, outcome, reply }) {
            if (dry_run) return turn_id == null && outcome == null && reply == null;
            return validMainTurn(turn_id) && turn_id !== letter.id && turnOutcomes.includes(outcome?.kind);
          },
          onStart() {
            resends.set(letter.id, { note: "Resend in progress. Wait for the result." });
          },
          onFinish(note, away) {
            if (note) resends.set(letter.id, { note, uncertainAt: navGen });
            else resends.delete(letter.id);
            if (away && !letter.resent_as) updateResend(letter, { replaceForm: true });
          },
          onReplyError(turn) {
            letter.resent_as = turn;
            updateResend(letter, { replaceForm: true });
          },
        });
      }
      if (focus) selected.focus();
    }
    updateResend = (letter, { replaceForm, reload }) => {
      if (signal.aborted) return;
      if (letter.resent_as) {
        recorded.set(letter.id, letter.resent_as);
        $(`resent-${letter.id}`)?.replaceWith(resentLink(letter));
      }
      if (replaceForm && selectedLetter?.id === letter.id) {
        const restore = keepSectionFocus(selected);
        select(selectedLetter, false);
        restore();
      }
      if (reload) return load(undefined, true);
    };
    if (!requestedId) selected.append(element("p", "Select a dead letter to review it."));
    return load();
  }

  async function deploymentsView(signal) {
    const data = await request("/v1/deployments", { signal });
    if (!data.deployments.length) { notice(content, "No deployments recorded."); return; }
    const timeline = element("ol", null, { class: "timeline", id: "deployment-timeline", "aria-label": "Deployment timeline, oldest first" });
    for (const deployment of data.deployments) {
      const item = element("li");
      const article = element("article");
      article.append(element("h2", `Epoch ${deployment.epoch}`), fields({ lsn: deployment.lsn, cause: deployment.cause, reason: deployment.reason, caller: deployment.token_id }));
      table(article, `Code at epoch ${deployment.epoch}`, [["Kind", (kind) => kind.kind], ["Code hash", (kind) => kind.code_hash], ["Schema", (kind) => kind.schema_version]], deployment.kinds);
      item.append(article);
      timeline.append(item);
    }
    content.append(timeline);
  }

  async function clusterView(signal) {
    const data = await request("/v1/cluster/status", { signal });
    const area = section(content, "Cluster status", "cluster-status");
    // The schema's null is unsupported, stale or unobserved: show it as null,
    // not as the em dash `text` gives an absent value (#1363).
    const shown = (value) => (value === null ? "null" : value);
    for (const [key, value] of Object.entries(data)) {
      if (Array.isArray(value) && value.length && value.every((row) => row !== null && typeof row === "object" && !Array.isArray(row))) {
        const keys = [...new Set(value.flatMap((row) => Object.keys(row)))];
        table(area, key.replaceAll("_", " "), keys.map((name) => [name.replaceAll("_", " "), (row) => shown(row[name])]), value);
      } else area.append(fields({ [key]: shown(value) }));
    }
  }

  function open(view, id) {
    const hash = `#${view}${id ? `/${encodeURIComponent(id)}` : ""}`;
    if (location.hash === hash) perform(() => navigate());
    else location.hash = hash;
  }

  function setTitle(view, id) {
    document.title = `Kronik · ${titles[view]}${id ? ` · ${id}` : ""}`;
  }

  async function navigate(focus = true) {
    resumeFocus = "view-title";
    const gen = ++navGen;
    navRunning = gen;
    controller?.abort();
    controller = new AbortController();
    const signal = controller.signal;
    updateLoginLinks();
    const [requested, encoded] = location.hash.slice(1).split("/");
    const view = Object.hasOwn(titles, requested) ? requested : "history";
    content.replaceChildren();
    $("error").hidden = true;
    $("error").textContent = "";
    $("status").textContent = "Loading…";
    $("view-title").textContent = titles[view];
    setTitle(view);
    for (const key of Object.keys(titles)) {
      const link = $(`nav-${key}`);
      if (key === view) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    if (focus) $("view-title").focus();
    content.setAttribute("aria-busy", "true");
    try {
      if (sessionCheckFailed) {
        const checking = $("session-retry-form").getAttribute("aria-busy") === "true";
        $("status").textContent = checking ? "Checking session…" : sessionRetryHint;
        return;
      }
      const id = encoded ? decodeURIComponent(encoded) : null;
      if (id && view !== "deadletters") setTitle(view, id);
      if (!has("read")) {
        notice(content, session?.authenticated ? "Missing read scope (or admin). Ask an operator for access." : "Sign in to load real data from the public API.");
        $("status").textContent = "Authentication and read scope are required.";
        return;
      }
      content.append(button("Refresh view", () => navigate(), { id: "refresh-button" }));
      let announcement;
      if (view === "history") await historyView(signal);
      else if (view === "turn") await turnView(id, signal);
      else if (view === "proposals") await proposalView(id, signal);
      else if (view === "deadletters") announcement = await deadlettersView(id, signal);
      else if (view === "deployments") await deploymentsView(signal);
      else if (view === "cluster") await clusterView(signal);
      if (!signal.aborted) $("status").textContent = announcement ?? `${titles[view]} loaded.`;
    } catch (error) {
      error.view = titles[view];
      throw error;
    } finally {
      if (!signal.aborted) content.setAttribute("aria-busy", "false");
      if (navRunning === gen) navRunning = 0;
    }
  }

  function beginAuth(button, message) {
    const heading = $("auth-title");
    const status = $("status");
    if (document.activeElement === button) heading.focus();
    $("error").hidden = true;
    status.textContent = message;
    button.form.setAttribute("aria-busy", "true");
    button.disabled = true;
    return (target) => {
      button.disabled = false;
      button.form.setAttribute("aria-busy", "false");
      if (status.textContent === message) status.textContent = "";
      if (document.activeElement === heading || document.activeElement === document.body) target?.focus();
    };
  }

  $("token-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const supplied = $("bearer-token").value;
    if (!/^[!-~]+$/.test(supplied)) {
      report(new Error("The token has a space, control character or non-ASCII character. Copy it again from the output of kronik token create."), "Token not sent.");
      return;
    }
    const finish = beginAuth($("token-connect"), "Checking token…");
    let verified = false;
    let target;
    try {
      verified = await checkSession({ bearer: supplied });
      if (!verified) return;
      $("token-alternative").open = false;
      await navigate(false);
      target = $("view-title");
    } catch (error) {
      if (verified && token === supplied && error.name !== "AbortError") $("bearer-token").value = supplied;
      const status = !verified && session?.authenticated ? "Token check failed. Your current session is unchanged." : undefined;
      report(error, status, false);
      target = $("error");
    } finally {
      finish(target);
      revealMutations();
    }
  });

  const logoutReason = $("logout-reason");
  bindReason(logoutReason, $("logout-button"));
  $("logout-form").addEventListener("submit", (event) => {
    event.preventDefault();
    if (!validateReason(logoutReason)) return;
    perform(async () => {
      const body = { reason: logoutReason.value, dry_run: $("logout-dry-run").checked };
      const finish = beginAuth($("logout-button"), "Signing out…");
      let target;
      try {
        if (!token) await request("/v1/auth/logout", { method: "POST", body, signal: null });
        if (body.dry_run) {
          $("status").textContent = "Logout dry run completed. You remain signed in.";
          target = $("logout-button");
        } else {
          clearAuth({ keepStatus: true });
          if (!await checkSession()) return;
          await navigate(false);
          $("status").textContent = session?.authenticated ? "Bearer token discarded. An existing cookie session is still signed in." : "Signed out of this tab. Ordinary bearer tokens are not revoked.";
          target = session?.authenticated ? $("view-title") : $("auth-title");
        }
      } catch (error) {
        report(error, undefined, false);
        target = $("error");
      } finally {
        finish(target);
      }
    });
  });

  document.querySelector('a[href="#main"]').addEventListener("click", (event) => {
    event.preventDefault();
    $("main").focus();
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) updateSessionWarning();
  });
  window.addEventListener("hashchange", () => perform(() => navigate()));
  // A refused login or callback lands here. The query is fixed and carries
  // no code, state or subject; it is removed so the address bar stays on /ui/.
  function announceSignInRefusal() {
    const params = new URLSearchParams(location.search);
    if (params.get("sign_in") !== "refused") return;
    params.delete("sign_in");
    const query = params.toString();
    history.replaceState(null, "", `${location.pathname}${query ? `?${query}` : ""}${location.hash}`);
    const box = $("error");
    const link = element("a", "Sign in with OIDC", { href: $("login-link").getAttribute("href") });
    box.replaceChildren(
      document.createTextNode("Sign-in failed. Sign in again. If this account should have access, an operator must map it to a live token. "),
      link
    );
    box.hidden = false;
    box.focus();
  }

  async function boot(retry = false) {
    const version = authVersion;
    const finish = retry ? beginAuth($("session-retry"), "Checking session…") : null;
    if (retry) $("session-status").textContent = "Checking session…";
    let target;
    try {
      if (!await checkSession()) return;
      await navigate(false);
      announceSignInRefusal();
      target = $("view-title");
    } catch (error) {
      if (version === authVersion && !session) {
        sessionCheckFailed = true;
        updateAuth();
        await navigate(false);
      }
      report(error, sessionCheckFailed ? sessionRetryHint : undefined, !retry);
      target = $("error");
    } finally {
      finish?.(target);
      revealMutations();
    }
  }
  $("session-retry-form").addEventListener("submit", (event) => {
    event.preventDefault();
    boot(true);
  });
  boot();
})();
