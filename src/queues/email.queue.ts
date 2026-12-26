import { Queue } from "bullmq";
import { EMAIL_QUEUE, queueConnection, type WelcomeEmailJob } from "./queue.config.js";

export const emailQueue = new Queue<WelcomeEmailJob>(EMAIL_QUEUE, {
  connection: queueConnection,
  // Keep Redis small: forget finished jobs after a while.
  defaultJobOptions: { removeOnComplete: 100, removeOnFail: 500 },
});

// Producer: the API only drops a message here and moves on.
// A fixed jobId means the same user can never get two welcome emails queued.
export type JobStatus = "pending" | "completed" | "failed" | "not_found";

// Status of this user's welcome email, for the frontend to poll.
export async function getWelcomeEmailStatus(userId: string): Promise<JobStatus> {
  const job = await emailQueue.getJob(`welcome-${userId}`);
  if (!job) return "not_found";
  const state = await job.getState();
  if (state === "completed" || state === "failed") return state;
  return "pending"; // waiting, active or delayed
}

export const enqueueWelcomeEmail = (data: WelcomeEmailJob) =>
  emailQueue.add("welcome", data, { jobId: `welcome-${data.userId}` });