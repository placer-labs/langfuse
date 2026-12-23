import { logger } from "@langfuse/shared/src/server";

const MAX_DISTINCT_STACKS = 50;

type ListenerWarning = Error & {
  emitter?: object;
  type?: string | symbol;
  count?: number;
};

/**
 * Logs each distinct process warning stack once, so the call site behind a
 * repeating warning such as MaxListenersExceededWarning is visible without
 * running the whole process under --trace-warnings.
 */
export const registerProcessWarningLogger = (): void => {
  const seen = new Set<string>();

  process.on("warning", (warning: ListenerWarning) => {
    const stack = warning.stack ?? `${warning.name}: ${warning.message}`;
    if (seen.has(stack) || seen.size >= MAX_DISTINCT_STACKS) return;
    seen.add(stack);

    logger.warn("Process warning stack", {
      warningName: warning.name,
      emitter: warning.emitter?.constructor?.name,
      event: warning.type?.toString(),
      listenerCount: warning.count,
      stack,
    });
  });
};
