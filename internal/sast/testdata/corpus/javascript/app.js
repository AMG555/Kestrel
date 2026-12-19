const handler = (req, res) => {
  const name = req.query.name;
  db.query("SELECT * FROM users WHERE name = '" + name + "'");
  const target = req.query.target;
  fetch(target);
  const body = req.body.html;
  document.getElementById("out").innerHTML = body;
  const code = req.body.code;
  eval(code);
  const password = "s3cr3t-value-987654";
  crypto.createHash("md5").update(body);
};

function redirect(req, res) {
  res.redirect(req.query.next);
}
