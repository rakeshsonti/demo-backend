import { config } from "../config.js";

// BullMQ keeps its jobs in the same Redis we already use.
const url = new URL(config.redisUrl);
export const queueConnection = {
  host: url.hostname,
  port: Number(url.port) || 6379,
  password: url.password || undefined,
  maxRetriesPerRequest: null, // required by BullMQ workers
};

export const EMAIL_QUEUE = "email";

export interface WelcomeEmailJob {
  userId: string;
  name: string;
  email: string; // never put passwords or tokens in a job
}