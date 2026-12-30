import {
  Backend,
  credentialsCallback,
  enableCredssp,
  init,
  legacyGraphics,
} from '@devolutions/iron-remote-desktop-rdp';

const { SessionBuilder, DesktopSize, InputTransaction, DeviceEvent } = Backend;
let initialized;

// Do not pass through native backtraces or server-controlled error strings.
function safeCode(stage, error) {
  let kind;
  try {
    kind = error?.kind?.();
  } catch {
    // A failed Wasm module may no longer expose its error value.
  }
  return 'RDP_' + stage + (Number.isInteger(kind) ? '_' + kind : '');
}

export function account(name) {
  const slash = name.indexOf('\\');
  return slash < 0
    ? { username: name }
    : { domain: name.slice(0, slash), username: name.slice(slash + 1) };
}

export async function openSession({
  canvas,
  destination,
  url,
  username,
  password,
  resolution,
  onStatus = () => {},
}) {
  let session;
  let phase = 'INIT';
  let closed = false;
  const report = (stage, meta = {}) => onStatus(stage, meta);
  try {
    report('initializing');
    initialized ??= init('error');
    await initialized;
    phase = 'CONNECT';
    report('connecting');
    const builder = new SessionBuilder()
      .destination(destination)
      .proxyAddress(url)
      .authToken('session') // Local RDCleanPath placeholder. The Worker authenticates the browser cookie.
      .desktopSize(new DesktopSize(...resolution))
      .renderCanvas(canvas)
      .setCursorStyleCallbackContext(canvas)
      .setCursorStyleCallback(() => {})
      .extension(enableCredssp(true))
      .extension(credentialsCallback(() => ({ ...account(username), password })))
      .extension(legacyGraphics(true));
    try {
      session = await builder.connect();
    } finally {
      builder.free();
    }
  } catch (error) {
    const code = safeCode(phase, error);
    report('error', { code });
    throw new Error(code);
  } finally {
    password = undefined;
  }

  function finish(error) {
    const requested = closed;
    closed = true;
    session.free();
    if (error && !requested) report('error', { code: safeCode('STREAM', error) });
    else report('closed');
  }
  let width, height, running;
  try {
    const size = session.desktopSize();
    ({ width, height } = size);
    size.free();
    running = session.run();
  } catch (error) {
    finish(error);
    throw new Error(safeCode('STREAM', error));
  }
  running.then(
    (result) => {
      result.free();
      finish();
    },
    (error) => finish(error),
  );
  report('connected', { width, height });

  function send(...events) {
    try {
      const tx = new InputTransaction();
      // Both addEvent and applyInputs take ownership of their arguments.
      for (const event of events) tx.addEvent(event);
      session.applyInputs(tx);
    } catch (error) {
      throw new Error(safeCode('INPUT', error));
    }
  }
  return {
    close() {
      if (closed) return;
      closed = true;
      try {
        try {
          session.releaseAllInputs();
        } finally {
          session.shutdown();
        }
      } catch (error) {
        throw new Error(safeCode('CLOSE', error));
      }
    },
    mouse(x, y, down, button = 0) {
      if (closed || !Number.isFinite(x) || !Number.isFinite(y)) return;
      const move = DeviceEvent.mouseMove(
        Math.max(0, Math.min(width - 1, Math.round(x))),
        Math.max(0, Math.min(height - 1, Math.round(y))),
      );
      if (down === true) send(move, DeviceEvent.mouseButtonPressed(button));
      else if (down === false) send(move, DeviceEvent.mouseButtonReleased(button));
      else send(move);
    },
    release() {
      if (!closed) session.releaseAllInputs();
    },
    wheel(vertical, amount, unit) {
      if (!closed) send(DeviceEvent.wheelRotations(vertical, amount, unit));
    },
    key(scancode, down) {
      if (closed || !Number.isInteger(scancode) || scancode <= 0 || scancode > 0xffff) return;
      send(down ? DeviceEvent.keyPressed(scancode) : DeviceEvent.keyReleased(scancode));
    },
  };
}
