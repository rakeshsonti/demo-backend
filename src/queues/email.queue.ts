import { Queue } from "bullmq";
import { EMAIL_QUEUE, queueConnection, type WelcomeEmailJob } from "./queue.config.js";

export const emailQueue = new Queue<WelcomeEmailJob>(EMAIL_QUEUE, {
  connection: queueConnection,
  // Keep Redis small: forget finished jobs after a while.
  defaultJobOptions: { removeOnComplete: 100, removeOnFail: 500 },
});

// Producer: the API only drops a message here and moves on.
// A fixed jobId means the same user can never get two welcome emails queued.
export const enqueueWelcomeEmail = (data: WelcomeEmailJob) =>
  emailQueue.add("welcome", data, { jobId: `welcome-${data.userId}` });