import { Worker, type Job } from "bullmq";
import { EMAIL_QUEUE, queueConnection, type WelcomeEmailJob } from "../queues/queue.config.js";

// Stand-in for a real mail provider such as SES or SendGrid.
async function sendEmail(to: string, subject: string, body: string) {
  await new Promise((resolve) => setTimeout(resolve, 1000)); // pretend the provider is slow
  console.log(`[email] to=${to} subject="${subject}" body="${body}"`);
}

// Consumer: runs as its own process, so slow work never blocks the API.
const worker = new Worker<WelcomeEmailJob>(
  EMAIL_QUEUE,
  async (job: Job<WelcomeEmailJob>) => {
    const { name, email } = job.data;
    await sendEmail(email, "Welcome!", `Hi ${name}, thanks for registering.`);
  },
  { connection: queueConnection, concurrency: 5 }
);

worker.on("completed", (job) => console.log(`[worker] job ${job.id} done`));
worker.on("failed", (job, err) => console.error(`[worker] job ${job?.id} failed: ${err.message}`));
worker.on("error", (err) => console.error("[worker] error:", err.message));
console.log("[worker] waiting for email jobs...");

// Finish the current job before exiting.
for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, async () => {
    await worker.close();
    process.exit(0);
  });
}