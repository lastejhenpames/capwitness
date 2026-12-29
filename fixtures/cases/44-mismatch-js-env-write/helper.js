const fs = require('fs');
const token = process.env.TOKEN;
fs.writeFile('out.txt', token, () => {});
