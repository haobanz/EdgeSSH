import {
  Backend,
  credentialsCallback,
  enableCredssp,
  init,
  gfxH264,
  legacyGraphics,
} from '@devolutions/iron-remote-desktop-rdp';

import { classifyIronError } from './diagnostics.mjs';

const { SessionBuilder, DesktopSize, InputTransaction, DeviceEvent } = Backend;
let initialized;

// Prepare the second, larger WebAssembly module before asking for a password.
export async function prepareClient() {
  initialized ??= init('error');
  try {
    await initialized;
  } catch {
    throw Error('RDP_INIT');
  }
}

export function account(name) {
  const slash = name.indexOf('\\');
  return slash < 0
    ? { username: name }
    : { domain: name.slice(0, slash), username: name.slice(slash + 1) };
}

// IronRDP checks the actual AVC profile with WebCodecs before advertising it.
export function graphicsOptions(mode, decoder = globalThis.VideoDecoder) {
  const smooth = mode === 'smooth';
  return {
    legacy: mode !== 'modern' && !smooth,
    h264: smooth && typeof decoder?.isConfigSupported === 'function',
  };
}

export async function openSession({
  canvas,
  destination,
  url,
  username,
  password,
  resolution,
  graphics,
  onStatus = () => {},
}) {
  let session;
  let phase = 'INIT';
  let closed = false;
  const report = (stage, meta = {}) => onStatus(stage, meta);
  try {
    report('initializing');
    await prepareClient();
    phase = 'CONNECT';
    report('connecting');
    const { legacy, h264 } = graphicsOptions(graphics);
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
      .extension(gfxH264(h264))
      .extension(legacyGraphics(legacy));
    try {
      session = await builder.connect();
    } finally {
      builder.free();
    }
  } catch (error) {
    const code = classifyIronError(error, phase);
    report('error', { code });
    throw new Error(code);
  } finally {
    password = undefined;
  }

  function finish(error) {
    const requested = closed;
    closed = true;
    session.free();
    if (error && !requested) report('error', { code: classifyIronError(error, 'STREAM') });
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
    throw new Error('RDP_STREAM');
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
    } catch {
      report('error', { code: 'RDP_INPUT' });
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
      } catch {
        // The transport may have already been closed by the server.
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
