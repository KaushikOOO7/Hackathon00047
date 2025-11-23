const bcrypt = require("bcryptjs");

async function generate() {
  const hash = await bcrypt.hash("1234", 10);
  console.log("Your bcrypt hash for password 1234:");
  console.log(hash);
}

generate();

