const _ = require("underscore");
const path = require("path");

const finalEnv = process.env.NODE_ENV || "development";

const allConf = require(path.resolve(__dirname + "/../config/env/all.js"));
const envConf = require(path.resolve(__dirname + "/../config/env/" + finalEnv.toLowerCase() + ".js")) || {};

const config = { ...allConf, ...envConf };

console.log(`Config loaded (env: ${finalEnv}), keys: ${Object.keys(config).join(", ")}`);

module.exports = config;
