// Synthetic static evidence only; do not run.
const keyPresent = Boolean(process.env.EXAMPLE_API_KEY);
console.log(keyPresent ? "configured" : "not configured");
