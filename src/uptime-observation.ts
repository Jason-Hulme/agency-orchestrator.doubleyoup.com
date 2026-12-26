// agency-orchestrator#255 (doubleyoup#22): the Worker's local mirror of app's outage state rules, used ONLY to keep
// the report retry queue bounded without losing a confirmed outage or recovery.
//
// app's rules (docs/uptime-monitoring.md, "The state rules"): a success is `up` and closes an open outage; one
// failure is `unconfirmed`; a failure in the slot right after a failure opens one outage; a missing slot restarts the
// streak; a failure while an outage is open only extends it.
//
// A report is SIGNIFICANT when app needs it to reach the right state: the first check of a generation, every change
// of state (up → unconfirmed, unconfirmed → down, unconfirmed → up, down → up) and the second failure that confirms
// an outage. A report that only repeats the state (up → up, or a failure that extends an open outage) is not: when a
// newer report of the same site is queued, an undelivered insignificant one is dropped. So during an app outage the
// queue holds the transitions plus the latest check of each site, not every sample, and app still opens and closes
// the same incidents once it answers again. app only loses the extra failure count of a long outage.

import { UPTIME_SLOT_MS } from "./uptime-protocol.js";

export type LocalObservedState = "pending" | "up" | "unconfirmed" | "down";

export interface LocalObservation {
  state: LocalObservedState;
  /** The slot of the last check, or null before the first check of the generation. */
  lastSlot: number | null;
  consecutiveFailures: number;
  openOutage: boolean;
}

export function initialLocalObservation(): LocalObservation {
  return { state: "pending", lastSlot: null, consecutiveFailures: 0, openOutage: false };
}

export interface ObservationStep {
  next: LocalObservation;
  significant: boolean;
}

export function observeCheck(previous: LocalObservation, slot: number, outcome: "up" | "down"): ObservationStep {
  const firstCheck = previous.lastSlot === null;

  if (outcome === "up") {
    const next: LocalObservation = { state: "up", lastSlot: slot, consecutiveFailures: 0, openOutage: false };
    const changedState = previous.state !== "up";
    return { next, significant: firstCheck || changedState };
  }

  if (previous.openOutage) {
    // The outage only continues: app extends it with or without this report.
    const next: LocalObservation = {
      state: "down",
      lastSlot: slot,
      consecutiveFailures: previous.consecutiveFailures + 1,
      openOutage: true,
    };
    return { next, significant: firstCheck };
  }

  let followsPreviousSlot = false;
  if (previous.lastSlot !== null) {
    followsPreviousSlot = slot - previous.lastSlot === UPTIME_SLOT_MS;
  }
  let consecutiveFailures = 1;
  if (followsPreviousSlot && previous.consecutiveFailures > 0) {
    consecutiveFailures = previous.consecutiveFailures + 1;
  }
  if (consecutiveFailures >= 2) {
    return {
      next: { state: "down", lastSlot: slot, consecutiveFailures, openOutage: true },
      significant: true,
    };
  }
  return {
    next: { state: "unconfirmed", lastSlot: slot, consecutiveFailures, openOutage: false },
    significant: true,
  };
}
