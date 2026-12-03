"use strict";

// The server answers a failed sign-in with a redirect back here (post/redirect/get), carrying the
// reason in the query string. This file turns that into a message and keeps the return path.
const query = new URLSearchParams(location.search);
const next = query.get("next");
if (next && next.startsWith("/") && !next.startsWith("//")) document.getElementById("next").value = next;

const MESSAGES = {
  invalid: ["critical", "!", "That username and password don't match. Check both and try again."],
  locked: ["critical", "!", `Too many attempts from this network. Try again in ${Number(query.get("wait")) || 15} minutes.`],
  unconfigured: ["critical", "!", "Sign-in isn't set up on this server yet. The administrator needs to set a password."],
};
const reason = query.get("error");
const message = MESSAGES[reason] || (query.has("signed_out") ? ["good", "✓", "You're signed out."] : null);
if (message) {
  const [kind, icon, text] = message;
  const box = document.getElementById("notice");
  box.className = `notice ${kind}`;
  box.querySelector(".notice-icon").textContent = icon;
  document.getElementById("notice-text").textContent = text;
  box.hidden = false;
}

const username = document.getElementById("username");
(reason === "invalid" ? document.getElementById("password") : username).focus();

document.querySelector("form").addEventListener("submit", () => {
  const button = document.getElementById("submit");
  button.disabled = true;
  button.textContent = "Signing in…";
});
