// DEMO: deliberately vulnerable browser code for SAST demonstration.
const apiKey = "sk-1234567890abcdefghijklmnop";
const searchTerm = new URLSearchParams(window.location.search).get("q");

function renderResults(results) {
  // DEMO: innerHTML is an XSS sink when content is user-controlled.
  document.getElementById("results").innerHTML = results;
}

function loadLabel() {
  // DEMO: dynamic evaluation of untrusted data.
  eval(searchTerm);
}
