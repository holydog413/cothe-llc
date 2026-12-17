/**
 * COTHE LLC front-desk chat and intake widget.
 *
 * COTHE_AI_API_BASE is the only place the API host is set. Change it when the
 * service moves (for example onto cothellc.com). This file has no tokens or
 * secrets — the browser calls the public API directly.
 *
 * The API must allow cross-origin browser requests from this site.
 */
(function () {
  "use strict";

  var COTHE_AI_API_BASE = "https://martin-aurora-r4.tail1043c5.ts.net:8443";

  var AUTHORIZE_HREF = "authorize/";
  var LIMITS = {
    message: 2000,
    history: 10,
    name: 120,
    contact: 200,
    company: 160,
    summary: 2000,
    transcript: 3500,
    render: 8000,
    response: 200000
  };
  var CHAT_TIMEOUT_MS = 60000;
  var HEALTH_TIMEOUT_MS = 8000;
  var WELCOME = "Hello — I'm the COTHE LLC front-desk assistant. We're a military veteran-owned team in Vienna, Ohio, offering network security assessments and IT support for homes and small businesses.\n\nAsk a question, or send your info and the team will follow up. Please never share passwords or other secrets in this chat.";

  var state = {
    tab: "chat",
    messages: [],
    chatBusy: false,
    intakeBusy: false,
    healthPending: false,
    healthAt: 0
  };

  var ui = {};

  function h(tag, props, children) {
    var node = document.createElement(tag);
    if (props) {
      Object.keys(props).forEach(function (key) {
        var value = props[key];
        if (value == null || value === false) return;
        if (key === "class") node.className = value;
        else if (key === "text") node.textContent = String(value);
        else if (key === "hidden") node.hidden = true;
        else if (key === "checked") node.checked = true;
        else node.setAttribute(key, value === true ? "" : String(value));
      });
    }
    (children || []).forEach(function (child) {
      if (child) node.append(child);
    });
    return node;
  }

  function apiUrl(path) {
    return COTHE_AI_API_BASE.replace(/\/+$/, "") + path;
  }

  function cleanText(value, max) {
    return String(value == null ? "" : value)
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
      .trim()
      .slice(0, max);
  }

  function cleanLine(value, max) {
    return cleanText(value, max).replace(/\s+/g, " ");
  }

  function isEmail(value) {
    return /[^\s@]+@[^\s@]+\.[^\s@]+/.test(value);
  }

  function isPhone(value) {
    var digits = value.replace(/\D/g, "");
    return digits.length >= 7 && digits.length <= 20;
  }

  function isContact(value) {
    return isEmail(value) || isPhone(value);
  }

  function pageWantsDark() {
    var root = document.documentElement;
    var explicit = root.getAttribute("data-theme") || root.getAttribute("data-color-scheme") || "";
    if (explicit === "dark") return true;
    if (explicit === "light") return false;
    if (root.classList.contains("dark") || root.classList.contains("theme-dark")) return true;
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }

  function syncTheme() {
    ui.root.classList.toggle("cothe-ask-dark", pageWantsDark());
  }

  function announce(text) {
    ui.announcer.textContent = "";
    window.setTimeout(function () {
      ui.announcer.textContent = text;
    }, 40);
  }

  function setStatus(mode, text) {
    ui.status.dataset.state = mode;
    ui.status.textContent = text;
  }

  function scrollLogToEnd() {
    ui.log.scrollTop = ui.log.scrollHeight;
  }

  function setChatBusy(busy) {
    state.chatBusy = busy;
    ui.chatInput.disabled = busy;
    ui.chatSend.disabled = busy;
    ui.chips.forEach(function (chip) { chip.disabled = busy; });
    ui.chatForm.setAttribute("aria-busy", busy ? "true" : "false");
  }

  function showTyping() {
    hideTyping();
    announce("COTHE AI is typing");
    var dots = h("span", { class: "cothe-ask-typing", "aria-hidden": "true" }, [
      h("i"), h("i"), h("i")
    ]);
    var hidden = h("span", { class: "cothe-ask-sr", text: "COTHE AI is typing" });
    ui.typing = h("div", { class: "cothe-ask-typing-row" }, [dots, hidden]);
    ui.log.append(ui.typing);
    scrollLogToEnd();
  }

  function hideTyping() {
    if (ui.typing && ui.typing.parentNode) ui.typing.parentNode.removeChild(ui.typing);
    ui.typing = null;
  }

  function appendMessage(role, content) {
    var item = h("div", {
      class: "cothe-ask-msg " + (role === "user" ? "cothe-ask-msg-user" : "cothe-ask-msg-assistant"),
      "data-role": role === "user" ? "user" : "assistant"
    });
    item.append(h("span", {
      class: "cothe-ask-sr",
      text: role === "user" ? "You. " : "COTHE AI. "
    }));
    item.append(document.createTextNode(content));
    ui.log.append(item);
    scrollLogToEnd();
    return item;
  }

  function authorizeAnchor(label, className) {
    var link = h("a", { href: AUTHORIZE_HREF, class: className || "cothe-ask-authlink" });
    link.textContent = label;
    return link;
  }

  function appendNotice(message, withRetry) {
    var box = h("div", { class: "cothe-ask-notice", role: "status" });
    box.append(h("p", { text: message }));
    var actions = h("div", { class: "cothe-ask-notice-actions" });
    actions.append(authorizeAnchor("Open the Authorization Form"));
    if (withRetry) {
      var retry = h("button", { type: "button", class: "cothe-ask-textbtn", text: "Try again" });
      retry.addEventListener("click", function () { requestReply(); });
      actions.append(retry);
    }
    box.append(actions);
    ui.log.append(box);
    scrollLogToEnd();
    announce(message);
  }

  function failureMessage(error, response) {
    if (response && response.status === 429) {
      return "We're getting too many requests at once. You can go straight to the Authorization Form, or try again in a moment.";
    }
    if (error && error.name === "AbortError") {
      return "The front desk is taking too long to respond. You can go straight to the Authorization Form, or try again in a moment.";
    }
    return "The front desk is temporarily unavailable. You can go straight to the Authorization Form, or try again in a moment.";
  }

  function request(path, options) {
    var controller = new AbortController();
    var timer = window.setTimeout(function () { controller.abort(); }, options.timeout || CHAT_TIMEOUT_MS);
    var init = {
      method: options.method,
      signal: controller.signal,
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      headers: { Accept: "application/json" }
    };
    if (options.body) {
      try {
        init.headers["Content-Type"] = "application/json";
        init.body = JSON.stringify(options.body);
      } catch (error) {
        window.clearTimeout(timer);
        return Promise.reject(error);
      }
    }
    return fetch(apiUrl(path), init).then(function (response) {
      window.clearTimeout(timer);
      return response;
    }, function (error) {
      window.clearTimeout(timer);
      throw error;
    });
  }

  function readJson(response) {
    var length = Number(response.headers.get("content-length") || 0);
    if (length > LIMITS.response) return Promise.resolve(null);
    return response.text().then(function (text) {
      if (!text || text.length > LIMITS.response) return null;
      try {
        return JSON.parse(text);
      } catch (error) {
        return null;
      }
    });
  }

  function displayReply(value) {
    var text = cleanText(value, LIMITS.render + 1);
    if (!text) return "";
    if (text.length > LIMITS.render) return text.slice(0, LIMITS.render) + "…";
    return text;
  }

  function checkHealth() {
    if (state.healthPending) return;
    if (ui.status.dataset.state === "online" && Date.now() - state.healthAt < 20000) return;
    state.healthPending = true;
    setStatus("checking", "Checking the front desk…");
    request("/health", { method: "GET", timeout: HEALTH_TIMEOUT_MS }).then(function (response) {
      if (response.status === 429) {
        setStatus("busy", "Front desk is busy right now");
        return null;
      }
      if (!response.ok) {
        setStatus("offline", "Front desk is offline right now");
        return null;
      }
      return readJson(response).then(function (data) {
        if (data && data.ok === true) {
          state.healthAt = Date.now();
          setStatus("online", "Front desk is online");
        } else {
          setStatus("offline", "Front desk is offline right now");
        }
      });
    }).catch(function () {
      setStatus("offline", "Front desk is offline right now");
    }).then(function () {
      state.healthPending = false;
    });
  }

  function remember(role, content) {
    state.messages.push({ role: role, content: content });
    if (state.messages.length > 40) {
      state.messages.splice(0, state.messages.length - 40);
    }
    syncTranscriptHint();
  }

  function payloadMessages() {
    return state.messages.slice(-LIMITS.history).map(function (message) {
      return {
        role: message.role === "assistant" ? "assistant" : "user",
        content: message.content.slice(0, LIMITS.message)
      };
    });
  }

  function requestReply() {
    if (state.chatBusy || !state.messages.length) return;
    setChatBusy(true);
    showTyping();
    request("/api/chat", {
      method: "POST",
      timeout: CHAT_TIMEOUT_MS,
      body: { messages: payloadMessages() }
    }).then(function (response) {
      if (response.status === 429) {
        setStatus("busy", "Front desk is busy right now");
        throw Object.assign(new Error("rate-limited"), { response: response });
      }
      if (!response.ok) {
        setStatus("offline", "Front desk is offline right now");
        throw Object.assign(new Error("unavailable"), { response: response });
      }
      return readJson(response).then(function (data) {
        var reply = data && typeof data.reply === "string" ? displayReply(data.reply) : "";
        if (!reply) {
          throw Object.assign(new Error("empty-reply"), { response: response });
        }
        state.healthAt = Date.now();
        setStatus("online", "Front desk is online");
        remember("assistant", reply);
        appendMessage("assistant", reply);
        announce("COTHE AI. " + reply);
      });
    }).catch(function (error) {
      var response = error && error.response ? error.response : null;
      if (!response && error && error.name !== "AbortError") {
        setStatus("offline", "Front desk is offline right now");
      }
      var message = failureMessage(error, response);
      appendNotice(message, true);
    }).then(function () {
      hideTyping();
      setChatBusy(false);
      if (!ui.panel.hidden && state.tab === "chat" && !window.matchMedia("(max-width: 640px)").matches) {
        ui.chatInput.focus();
      }
    });
  }

  function sendChat() {
    if (state.chatBusy) return;
    var text = cleanText(ui.chatInput.value, LIMITS.message);
    if (!text) return;
    ui.chatInput.value = "";
    ui.chatInput.style.height = "";
    remember("user", text);
    appendMessage("user", text);
    requestReply();
  }

  function resizeChat() {
    ui.chatInput.style.height = "auto";
    ui.chatInput.style.height = Math.min(ui.chatInput.scrollHeight, 120) + "px";
  }

  function buildTranscript() {
    var lines = [];
    state.messages.forEach(function (message) {
      var content = message.content.replace(/\s+/g, " ").trim();
      if (!content) return;
      lines.push((message.role === "user" ? "Visitor" : "COTHE AI") + ": " + content);
    });
    var text = lines.join("\n");
    if (text.length <= LIMITS.transcript) return text;
    var sliced = text.slice(text.length - LIMITS.transcript);
    var newline = sliced.indexOf("\n");
    return "…\n" + (newline >= 0 ? sliced.slice(newline + 1) : sliced);
  }

  function syncTranscriptHint() {
    var hasChat = state.messages.some(function (message) { return message.role === "user"; });
    ui.transcriptHint.hidden = !hasChat;
  }

  function setFieldError(input, errorEl, message) {
    errorEl.textContent = message || "";
    if (message) {
      input.setAttribute("aria-invalid", "true");
      input.setAttribute("aria-describedby", errorEl.id);
    } else {
      input.removeAttribute("aria-invalid");
      input.removeAttribute("aria-describedby");
    }
  }

  function clearIntakeErrors() {
    setFieldError(ui.nameInput, ui.errors.name, "");
    setFieldError(ui.contactInput, ui.errors.contact, "");
    setFieldError(ui.summaryInput, ui.errors.summary, "");
    ui.errors.clientType.textContent = "";
    ui.typeField.removeAttribute("aria-invalid");
  }

  function revealField(input) {
    var field = input.closest(".cothe-ask-field, .cothe-ask-fieldset") || input;
    var scroller = ui.intake;
    var delta = field.getBoundingClientRect().top - scroller.getBoundingClientRect().top - 8;
    scroller.scrollTop += delta;
    input.focus({ preventScroll: true });
  }

  function showIntakeBanner(message) {
    ui.banner.replaceChildren();
    ui.banner.hidden = false;
    ui.banner.append(h("p", { text: message }));
    var actions = h("div", { class: "cothe-ask-banner-actions" });
    actions.append(authorizeAnchor("Open the Authorization Form"));
    ui.banner.append(actions);
    ui.intake.scrollTop = 0;
  }

  function clearIntakeBanner() {
    ui.banner.replaceChildren();
    ui.banner.hidden = true;
  }

  function intakeValues() {
    var selected = ui.intakeForm.querySelector('input[name="client_type"]:checked');
    return {
      name: cleanLine(ui.nameInput.value, LIMITS.name),
      contact: cleanLine(ui.contactInput.value, LIMITS.contact),
      client_type: selected ? selected.value : "",
      company: cleanLine(ui.companyInput.value, LIMITS.company),
      summary: cleanText(ui.summaryInput.value, LIMITS.summary)
    };
  }

  function validateIntake(values) {
    var errors = {};
    if (!values.name) errors.name = "Please enter your name.";
    if (!values.contact) errors.contact = "Please enter an email address or phone number.";
    else if (!isContact(values.contact)) errors.contact = "Use an email address, a phone number, or both.";
    if (values.client_type !== "Home" && values.client_type !== "Business") {
      errors.client_type = "Choose Home or Business.";
    }
    if (!values.summary) errors.summary = "Please tell us how we can help.";
    return errors;
  }

  function showIntakeSuccess() {
    ui.form.hidden = true;
    ui.lead.hidden = true;
    ui.transcriptHint.hidden = true;
    clearIntakeBanner();
    ui.success.hidden = false;
    ui.intake.scrollTop = 0;
    announce("Sent to the COTHE team!");
    ui.successLink.focus();
  }

  function submitIntake(event) {
    event.preventDefault();
    if (state.intakeBusy) return;
    clearIntakeBanner();
    var values = intakeValues();
    var errors = validateIntake(values);
    setFieldError(ui.nameInput, ui.errors.name, errors.name || "");
    setFieldError(ui.contactInput, ui.errors.contact, errors.contact || "");
    setFieldError(ui.summaryInput, ui.errors.summary, errors.summary || "");
    ui.errors.clientType.textContent = errors.client_type || "";
    if (errors.client_type) ui.typeField.setAttribute("aria-invalid", "true");
    else ui.typeField.removeAttribute("aria-invalid");
    if (errors.name) { revealField(ui.nameInput); return; }
    if (errors.contact) { revealField(ui.contactInput); return; }
    if (errors.client_type) { revealField(ui.homeRadio); return; }
    if (errors.summary) { revealField(ui.summaryInput); return; }

    var transcript = buildTranscript();
    var body = {
      name: values.name,
      contact: values.contact,
      client_type: values.client_type,
      company: values.company,
      summary: values.summary,
      transcript: transcript
    };

    state.intakeBusy = true;
    ui.intakeSend.disabled = true;
    ui.intakeSend.textContent = "Sending…";
    request("/api/intake", { method: "POST", timeout: CHAT_TIMEOUT_MS, body: body }).then(function (response) {
      if (response.status === 429) {
        setStatus("busy", "Front desk is busy right now");
        throw Object.assign(new Error("rate-limited"), { response: response });
      }
      if (!response.ok) {
        setStatus("offline", "Front desk is offline right now");
        throw Object.assign(new Error("unavailable"), { response: response });
      }
      return readJson(response).then(function (data) {
        if (!data || data.ok !== true) {
          throw Object.assign(new Error("not-ok"), { response: response });
        }
        state.healthAt = Date.now();
        setStatus("online", "Front desk is online");
        showIntakeSuccess();
      });
    }).catch(function (error) {
      var response = error && error.response ? error.response : null;
      if (!response && error && error.name !== "AbortError") {
        setStatus("offline", "Front desk is offline right now");
      }
      showIntakeBanner(failureMessage(error, response));
    }).then(function () {
      state.intakeBusy = false;
      ui.intakeSend.disabled = false;
      ui.intakeSend.textContent = "Send to COTHE team";
    });
  }

  function selectTab(name, options) {
    state.tab = name;
    ui.tabButtons.forEach(function (button) {
      var selected = button.getAttribute("data-tab") === name;
      button.setAttribute("aria-selected", selected ? "true" : "false");
      button.tabIndex = selected ? 0 : -1;
    });
    ui.chat.hidden = name !== "chat";
    ui.intake.hidden = name !== "intake";
    if (name === "intake") syncTranscriptHint();
    if (options && options.focusTab) {
      var active = name === "chat" ? ui.tabButtons[0] : ui.tabButtons[1];
      active.focus();
    }
    if (options && options.focusField) {
      if (name === "intake") ui.nameInput.focus();
      else ui.chatInput.focus();
    }
  }

  function openPanel() {
    ui.panel.hidden = false;
    ui.launcher.setAttribute("aria-expanded", "true");
    ui.launcher.setAttribute("aria-label", "Close Ask COTHE AI front desk chat");
    window.requestAnimationFrame(function () {
      window.requestAnimationFrame(function () {
        ui.panel.classList.add("is-open");
      });
    });
    placePanel();
    var mobile = window.matchMedia("(max-width: 640px)").matches;
    if (!state.messages.length) ui.log.scrollTop = 0;
    if (mobile) ui.panel.focus();
    else if (state.tab === "chat") ui.chatInput.focus();
    else ui.nameInput.focus();
    checkHealth();
  }

  function placePanel() {
    var mobile = window.matchMedia("(max-width: 640px)").matches;
    if (!mobile) {
      ui.panel.style.top = "";
      return;
    }
    var header = document.querySelector(".site-header");
    var headerBottom = header ? Math.ceil(header.getBoundingClientRect().bottom) : 96;
    ui.panel.style.top = (headerBottom + 8) + "px";
  }

  function closePanel(options) {
    ui.panel.classList.remove("is-open");
    ui.panel.hidden = true;
    ui.launcher.setAttribute("aria-expanded", "false");
    ui.launcher.setAttribute("aria-label", "Open Ask COTHE AI front desk chat");
    if (!options || options.restoreFocus !== false) ui.launcher.focus();
  }

  function togglePanel() {
    if (ui.panel.hidden) openPanel();
    else closePanel();
  }

  function chatIcon() {
    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", "22");
    svg.setAttribute("height", "22");
    svg.setAttribute("aria-hidden", "true");
    var path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("fill", "currentColor");
    path.setAttribute("d", "M5 4.75h14A2.25 2.25 0 0 1 21.25 7v8A2.25 2.25 0 0 1 19 17.25H9.1L5.4 20.2a.75.75 0 0 1-1.15-.63V7A2.25 2.25 0 0 1 5 4.75Z");
    svg.append(path);
    return svg;
  }

  function field(id, label, input) {
    var error = h("small", { class: "cothe-ask-error", id: id + "-error" });
    var wrap = h("label", { class: "cothe-ask-field" }, [
      h("span", { text: label }),
      input,
      error
    ]);
    return { wrap: wrap, error: error };
  }

  function build() {
    if (document.querySelector(".cothe-ask")) return;
    var root = h("div", { class: "cothe-ask" });
    var announcer = h("div", { class: "cothe-ask-sr", "aria-live": "polite", "aria-atomic": "true" });

    var status = h("p", { class: "cothe-ask-status", "data-state": "checking", text: "Checking the front desk…" });
    var close = h("button", { type: "button", class: "cothe-ask-close", "aria-label": "Close chat", text: "×" });
    var head = h("div", { class: "cothe-ask-head" }, [
      h("div", {}, [
        h("p", { class: "cothe-ask-kicker", text: "Front desk" }),
        h("h2", { id: "cothe-ask-title", text: "Ask COTHE AI" }),
        status
      ]),
      close
    ]);

    var tabChat = h("button", {
      type: "button",
      class: "cothe-ask-tab",
      id: "cothe-ask-tab-chat",
      role: "tab",
      "aria-selected": "true",
      "aria-controls": "cothe-ask-panel-chat",
      "data-tab": "chat",
      text: "Chat"
    });
    var tabIntake = h("button", {
      type: "button",
      class: "cothe-ask-tab",
      id: "cothe-ask-tab-intake",
      role: "tab",
      "aria-selected": "false",
      "aria-controls": "cothe-ask-panel-intake",
      "data-tab": "intake",
      tabindex: "-1",
      text: "Send to Team"
    });
    var tabs = h("div", { class: "cothe-ask-tabs", role: "tablist", "aria-label": "Front desk sections" }, [tabChat, tabIntake]);

    var log = h("div", { class: "cothe-ask-log", id: "cothe-ask-log", "aria-label": "Conversation" });
    var chipServices = h("button", { type: "button", class: "cothe-ask-chip", "data-prompt": "What services do you offer?", text: "What services do you offer?" });
    var chipHow = h("button", { type: "button", class: "cothe-ask-chip", "data-prompt": "How does a network assessment work?", text: "How does a network assessment work?" });
    var chipIntake = h("button", { type: "button", class: "cothe-ask-chip", "data-action": "intake", text: "Request a callback / intake" });
    var chips = h("div", { class: "cothe-ask-chips" }, [chipServices, chipHow, chipIntake]);
    var chatInput = h("textarea", {
      id: "cothe-ask-input",
      rows: "2",
      maxlength: String(LIMITS.message),
      placeholder: "Ask about assessments or IT support…",
      "aria-label": "Message to COTHE AI",
      autocomplete: "off"
    });
    var chatSend = h("button", { type: "submit", class: "btn btn-primary", text: "Send" });
    var chatForm = h("form", { class: "cothe-ask-composer", action: "" }, [chatInput, chatSend]);
    var chat = h("div", {
      class: "cothe-ask-chat",
      id: "cothe-ask-panel-chat",
      role: "tabpanel",
      "aria-labelledby": "cothe-ask-tab-chat"
    }, [
      log,
      chips,
      h("p", { class: "cothe-ask-hint", text: "Never share passwords or other secrets." }),
      chatForm
    ]);

    var nameInput = h("input", {
      id: "cothe-ask-name",
      type: "text",
      name: "name",
      maxlength: String(LIMITS.name),
      autocomplete: "name",
      required: true,
      "aria-required": "true"
    });
    var contactInput = h("input", {
      id: "cothe-ask-contact",
      type: "text",
      name: "contact",
      maxlength: String(LIMITS.contact),
      autocomplete: "on",
      autocapitalize: "off",
      spellcheck: "false",
      placeholder: "jane@example.com or 330-555-0100",
      required: true,
      "aria-required": "true"
    });
    var companyInput = h("input", {
      id: "cothe-ask-company",
      type: "text",
      name: "company",
      maxlength: String(LIMITS.company),
      autocomplete: "organization",
      placeholder: "Optional"
    });
    var summaryInput = h("textarea", {
      id: "cothe-ask-summary",
      name: "summary",
      rows: "4",
      maxlength: String(LIMITS.summary),
      required: true,
      "aria-required": "true",
      placeholder: "Tell us what you need help with"
    });
    var nameField = field("cothe-ask-name", "Name *", nameInput);
    var contactField = field("cothe-ask-contact", "Email or phone *", contactInput);
    var companyField = field("cothe-ask-company", "Company (optional)", companyInput);
    var summaryField = field("cothe-ask-summary", "How can we help? *", summaryInput);

    var homeRadio = h("input", { type: "radio", name: "client_type", value: "Home", checked: true });
    var businessRadio = h("input", { type: "radio", name: "client_type", value: "Business" });
    var typeError = h("small", { class: "cothe-ask-error", id: "cothe-ask-type-error" });
    var typeField = h("fieldset", { class: "cothe-ask-fieldset" }, [
      h("legend", { text: "Home or Business" }),
      h("div", { class: "cothe-ask-segment" }, [
        h("label", {}, [homeRadio, document.createTextNode("Home")]),
        h("label", {}, [businessRadio, document.createTextNode("Business")])
      ]),
      typeError
    ]);

    var intakeSend = h("button", { type: "submit", class: "btn btn-primary", text: "Send to COTHE team" });
    var form = h("form", { class: "cothe-ask-form", novalidate: true, action: "" }, [
      nameField.wrap,
      contactField.wrap,
      typeField,
      companyField.wrap,
      summaryField.wrap,
      intakeSend
    ]);
    var lead = h("p", {
      class: "cothe-ask-intake-lead",
      text: "Share your name and the best way to reach you. Don't include passwords or other secrets."
    });
    var transcriptHint = h("p", {
      class: "cothe-ask-hintline",
      hidden: true,
      text: "A short excerpt of your chat will be included so the team has context."
    });
    var banner = h("div", { class: "cothe-ask-banner", hidden: true, role: "alert" });
    var successLink = authorizeAnchor("Open the Authorization Form", "btn btn-primary");
    var backToChat = h("button", { type: "button", class: "cothe-ask-textbtn", text: "Back to chat" });
    var success = h("div", { class: "cothe-ask-success", hidden: true, role: "status" }, [
      h("div", { class: "cothe-ask-success-mark", "aria-hidden": "true", text: "✓" }),
      h("h3", { text: "Sent to the COTHE team!" }),
      h("p", { text: "Thanks — your note is with the team. When you're ready for testing, complete the authorization form so we have written permission before any work begins." }),
      successLink,
      backToChat
    ]);
    var intake = h("div", {
      class: "cothe-ask-intake",
      id: "cothe-ask-panel-intake",
      role: "tabpanel",
      "aria-labelledby": "cothe-ask-tab-intake",
      hidden: true
    }, [
      lead,
      banner,
      transcriptHint,
      form,
      success
    ]);

    var panel = h("section", {
      class: "cothe-ask-panel",
      id: "cothe-ask-panel",
      role: "dialog",
      "aria-modal": "false",
      "aria-labelledby": "cothe-ask-title",
      hidden: true,
      tabindex: "-1"
    }, [head, h("div", { class: "cothe-ask-accentbar" }), tabs, h("div", { class: "cothe-ask-body" }, [chat, intake])]);

    var launcher = h("button", {
      type: "button",
      class: "cothe-ask-launcher",
      "aria-expanded": "false",
      "aria-controls": "cothe-ask-panel",
      "aria-label": "Open Ask COTHE AI front desk chat"
    }, [
      h("span", { class: "cothe-ask-launcher-icon", "aria-hidden": "true" }, [chatIcon()]),
      h("span", { class: "cothe-ask-launcher-copy" }, [
        h("span", { class: "cothe-ask-badge", text: "Front desk" }),
        h("span", { class: "cothe-ask-launcher-label", text: "Ask COTHE AI" })
      ])
    ]);

    root.append(announcer, panel, launcher);
    document.body.append(root);

    ui.root = root;
    ui.announcer = announcer;
    ui.panel = panel;
    ui.launcher = launcher;
    ui.status = status;
    ui.log = log;
    ui.chat = chat;
    ui.intake = intake;
    ui.chatInput = chatInput;
    ui.chatSend = chatSend;
    ui.chatForm = chatForm;
    ui.chips = [chipServices, chipHow, chipIntake];
    ui.tabButtons = [tabChat, tabIntake];
    ui.nameInput = nameInput;
    ui.contactInput = contactInput;
    ui.companyInput = companyInput;
    ui.summaryInput = summaryInput;
    ui.homeRadio = homeRadio;
    ui.errors = {
      name: nameField.error,
      contact: contactField.error,
      summary: summaryField.error,
      clientType: typeError
    };
    ui.typeField = typeField;
    ui.form = form;
    ui.intakeForm = form;
    ui.intakeSend = intakeSend;
    ui.banner = banner;
    ui.success = success;
    ui.successLink = successLink;
    ui.transcriptHint = transcriptHint;
    ui.lead = lead;

    appendMessage("assistant", WELCOME);

    launcher.addEventListener("click", togglePanel);
    close.addEventListener("click", closePanel);
    tabChat.addEventListener("click", function () { selectTab("chat"); });
    tabIntake.addEventListener("click", function () { selectTab("intake"); });
    tabs.addEventListener("keydown", function (event) {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      event.preventDefault();
      var order = ["chat", "intake"];
      var index = order.indexOf(state.tab);
      var delta = event.key === "ArrowRight" ? 1 : -1;
      selectTab(order[(index + delta + order.length) % order.length], { focusTab: true });
    });

    chipServices.addEventListener("click", function () {
      ui.chatInput.value = chipServices.getAttribute("data-prompt");
      sendChat();
    });
    chipHow.addEventListener("click", function () {
      ui.chatInput.value = chipHow.getAttribute("data-prompt");
      sendChat();
    });
    chipIntake.addEventListener("click", function () {
      selectTab("intake", { focusField: true });
    });

    chatForm.addEventListener("submit", function (event) {
      event.preventDefault();
      sendChat();
    });
    chatInput.addEventListener("keydown", function (event) {
      if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
        event.preventDefault();
        if (!event.repeat) sendChat();
      }
    });
    chatInput.addEventListener("input", resizeChat);
    form.addEventListener("submit", submitIntake);
    backToChat.addEventListener("click", function () { selectTab("chat", { focusField: true }); });
    [nameInput, contactInput, summaryInput].forEach(function (input) {
      input.addEventListener("input", function () {
        var errorEl = input === nameInput ? ui.errors.name : input === contactInput ? ui.errors.contact : ui.errors.summary;
        if (input.getAttribute("aria-invalid") === "true") setFieldError(input, errorEl, "");
      });
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && !ui.panel.hidden) {
        event.preventDefault();
        closePanel();
      }
    });
    document.addEventListener("pointerdown", function (event) {
      if (ui.panel.hidden) return;
      var target = event.target;
      if (!(target instanceof Node)) return;
      if (panel.contains(target) || launcher.contains(target)) return;
      closePanel({ restoreFocus: false });
    });

    syncTheme();
    window.addEventListener("resize", function () {
      if (!ui.panel.hidden) placePanel();
    });
    var themeQuery = window.matchMedia("(prefers-color-scheme: dark)");
    if (themeQuery.addEventListener) themeQuery.addEventListener("change", syncTheme);
    var observer = new MutationObserver(syncTheme);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme", "data-color-scheme", "class"] });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", build);
  } else {
    build();
  }
})();
