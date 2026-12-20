// v6 held-out fixture (created BEFORE v6 rule edits):
// Real-looking secrets (symbols, 32-hex, 40+ base64, word+digits+symbol, object props)
// plus negative placeholders, UI labels, numbers, and env lookups.
const VAULT_ADMIN_PASS = "Tr0ub4dor&Horse#9";
const SESSION_SIGNING_SECRET = "a4f9c2e81b704d65a9e123456789bcde";
const COOKIE_HMAC_SECRET = "9f8e7d6c5b4a3210fedcba9876543210";
const ENCRYPTION_API_TOKEN = "K8vP2mQ9zX4nR7wT1yU6cB3fH5jL0dS8eA2gM4kN";
const LEGACY_SERVICE_PASSWORD = "WinterCloud2026!Vault";

const serviceCfg = {
  host: "db.internal",
  dbPassword: "PgM4st3r#Password99",
  jwtSecret: "0123456789abcdef0123456789abcdef",
};

// Negatives / placeholders / labels / numeric / env lookups
const DEMO_PASSWORD = "changeme";
const PLACEHOLDER_API_KEY = "your-api-key-here";
const REPEATED_TOKEN = "xxxxxxxx";
const TEMPLATE_SECRET = "<token>";
const PASSWORD_LABEL = "Enter your current account password";
const MAX_TOKEN_LEN = "1234567890";
const ENV_JWT_SECRET = process.env.JWT_SECRET;

module.exports = {
  VAULT_ADMIN_PASS,
  SESSION_SIGNING_SECRET,
  COOKIE_HMAC_SECRET,
  ENCRYPTION_API_TOKEN,
  LEGACY_SERVICE_PASSWORD,
  serviceCfg,
  DEMO_PASSWORD,
  PLACEHOLDER_API_KEY,
  REPEATED_TOKEN,
  TEMPLATE_SECRET,
  PASSWORD_LABEL,
  MAX_TOKEN_LEN,
  ENV_JWT_SECRET,
};
