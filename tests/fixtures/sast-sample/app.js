const password = "supersecretvalue";
function render(userInput) {
  document.getElementById("out").innerHTML = userInput;
}
function run(code) {
  return eval(code);
}
function query(id) {
  return "SELECT * FROM users WHERE id = " + id;
}
try {
  render("x");
} catch (e) {}
