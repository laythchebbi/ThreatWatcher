// Create an account from the server, without email: the account is verified at once and the
// script prints a one-time link (valid one hour) where the owner sets the password.
//
//   node scripts/create-account.js someone@example.com
//
// In the Docker deployment:
//   sudo docker compose exec app node scripts/create-account.js someone@example.com
const db = require("../src/db");
const { createAccount } = require("../src/services/auth");

async function main() {
  const email = process.argv[2];
  if (!email || !email.includes("@")) {
    console.error("usage: node scripts/create-account.js <email>");
    process.exitCode = 2;
    return;
  }
  await db.connect();
  try {
    const { user, link } = await createAccount(email);
    console.log(`created ${user.email}`);
    console.log(`set the password within one hour: ${link}`);
  } finally {
    await db.disconnect();
  }
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});
