// Error handling middleware

const errorHandler = (err, req, res, next) => {

    "use strict";

    if (err && err.code === "EBADCSRFTOKEN") {
        console.error(`CSRF token rejected: ${req.method} ${req.originalUrl}`);
        res.status(403);
        return res.render("error-template", { error: "Запит відхилено (недійсний CSRF-токен)." });
    }

    console.error(err.message);
    console.error(err.stack);
    const status = err.status && err.status >= 400 && err.status < 500 ? err.status : 500;
    res.status(status);
    return res.render("error-template", {
        error: status === 500 ? "Внутрішня помилка сервера." : "Некоректний запит."
    });
};

module.exports = { errorHandler };
