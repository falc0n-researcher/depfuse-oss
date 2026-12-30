const _ = require('lodash');

// Renders a user-supplied report template. Reaches lodash.template.
module.exports = function report(req, res) {
  const render = _.template(req.query.layout || '<h1><%= title %></h1>');
  const fields = _.pick(req.query, ['title', 'owner']);
  res.send(render(fields));
};
