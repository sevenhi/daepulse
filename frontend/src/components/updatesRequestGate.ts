export interface RequestGate {
  next: () => number;
  isCurrent: (sequence: number) => boolean;
}

// Monotonic request sequencing for the system updates card. Only the newest
// issued request (for example a manual check=1 click) is allowed to apply its
// response or error; an older in-flight local mount GET is ignored.
export function createRequestGate(): RequestGate {
  let current = 0;
  return {
    next() {
      current += 1;
      return current;
    },
    isCurrent(sequence: number) {
      return sequence === current;
    },
  };
}
