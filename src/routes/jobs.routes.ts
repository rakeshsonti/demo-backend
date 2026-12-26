import { Router } from "express";
import { requireAuth } from "../middleware/auth.middleware.js";
import { getWelcomeEmailStatus } from "../queues/email.queue.js";

export const jobsRouter = Router();

// The job id comes from the logged-in user, so nobody can look at another user's job.
jobsRouter.get("/jobs/welcome-email", requireAuth, async (_req, res) => {
  const { sub, authProvider } = res.locals.user;
  if (authProvider !== "jwt" || !sub) return void res.json({ state: "not_found" });
  res.json({ state: await getWelcomeEmailStatus(sub) });
});