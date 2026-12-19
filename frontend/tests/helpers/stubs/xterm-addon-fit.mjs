// Fake @xterm/addon-fit: fit() only counts calls in globalThis.__fitCalls.
export class FitAddon {
  fit() {
    globalThis.__fitCalls = (globalThis.__fitCalls || 0) + 1;
  }
}
