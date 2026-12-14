// default app configuration
const required = (name) => {
    const value = process.env[name];
    if (!value) {
        throw new Error(`Environment variable ${name} is not set`);
    }
    return value;
};

const port = process.env.PORT || 4000;
const db = required("MONGODB_URI");

module.exports = {
    port,
    db,
    cookieSecret: required("COOKIE_SECRET"),
    cookieSecure: process.env.COOKIE_SECURE === "true",
    sessionMaxAgeMs: 30 * 60 * 1000,
    cryptoKey: required("CRYPTO_KEY"),
    cryptoAlgo: "aes256",
    hostName: "localhost",
    environmentalScripts: []
};
