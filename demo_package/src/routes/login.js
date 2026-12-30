// After login, sends the user back where they came from. Reaches
// express res.redirect (open redirect / XSS advisories).
module.exports = function login(req, res) {
  if (!req.body || !req.body.user) {
    return res.status(400).send('missing user');
  }
  res.redirect(req.query.next || '/');
};
