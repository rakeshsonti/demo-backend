import express from "express";
import session from "express-session";
import cookieParser from "cookie-parser";
import cors from "cors";
import { config } from "./config.js";
import { authRouter } from "./routes/auth.routes.js";
import { jobsRouter } from "./routes/jobs.routes.js";
import { requireAuth } from "./middleware/auth.middleware.js";

const app = express();

app.use(cors({ origin: config.frontendUrl, credentials: true }));
app.use(express.json());
app.use(cookieParser());
app.use(
  session({
    secret: config.sessionSecret,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: config.isProduction, sameSite: "lax" },
  })
);

app.use(authRouter);
app.use(jobsRouter);
app.get("/profile", requireAuth, (_req, res) => {
  res.json({ user: res.locals.user });
});

app.listen(config.port, () => {
  console.log(`Auth server running at http://localhost:${config.port}`);
});