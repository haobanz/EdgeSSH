// Set 1 scan codes. IronRDP encodes extended keys in the high byte.
const keys = new Map();
function row(start, names) {
  names.split(' ').forEach((name, i) => keys.set(name, start + i));
}
row(
  1,
  'Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab',
);
row(
  0x10,
  'KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft',
);
row(0x1e, 'KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash');
row(
  0x2c,
  'KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space CapsLock',
);
row(
  0x3b,
  'F1 F2 F3 F4 F5 F6 F7 F8 F9 F10 NumLock ScrollLock Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal',
);
row(0x56, 'IntlBackslash F11 F12');
row(0xe01c, 'NumpadEnter ControlRight');
row(0xe035, 'NumpadDivide');
row(0xe038, 'AltRight');
row(0xe047, 'Home ArrowUp PageUp');
row(0xe04b, 'ArrowLeft');
row(0xe04d, 'ArrowRight');
row(0xe04f, 'End ArrowDown PageDown Insert Delete');
row(0xe05b, 'MetaLeft MetaRight ContextMenu');

export function bindInputs(canvas, session, width, height) {
  const controller = new AbortController();
  const opts = { signal: controller.signal };
  function fit() {
    const area = canvas.parentElement;
    const scale = Math.min(area.clientWidth / width, area.clientHeight / height);
    canvas.style.width = Math.floor(width * scale) + 'px';
    canvas.style.height = Math.floor(height * scale) + 'px';
  }
  const resize = new ResizeObserver(fit);
  resize.observe(canvas.parentElement);
  fit();

  let frame = null;
  let pending = null;
  let lastX, lastY;
  function mouse(e, down) {
    const box = canvas.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const x = Math.max(0, Math.min(width - 1, Math.round(((e.clientX - box.left) * width) / box.width)));
    const y = Math.max(0, Math.min(height - 1, Math.round(((e.clientY - box.top) * height) / box.height)));
    if (down === undefined && x === lastX && y === lastY) return;
    lastX = x;
    lastY = y;
    session.mouse(x, y, down, e.button);
  }
  // Send the first point immediately. During a burst, measure and send only the
  // latest point per frame, without rescheduling the frame on each move.
  function move(e) {
    if (frame !== null) {
      pending = e;
      return;
    }
    pending = null;
    frame = requestAnimationFrame(() => {
      frame = null;
      if (pending) move(pending);
    });
    mouse(e);
  }
  function cancelMove() {
    if (frame !== null) cancelAnimationFrame(frame);
    frame = pending = null;
  }
  function flushMove() {
    const latest = pending;
    cancelMove();
    if (latest) mouse(latest);
  }
  function release() {
    cancelMove();
    lastX = lastY = undefined;
    session.release();
  }

  for (const type of ['keydown', 'keyup']) {
    canvas.addEventListener(
      type,
      (e) => {
        const code = keys.get(e.code);
        if (!code || e.isComposing) return;
        e.preventDefault();
        flushMove();
        session.key(code, type === 'keydown');
      },
      opts,
    );
  }
  for (const type of ['pointerdown', 'pointermove', 'pointerup']) {
    canvas.addEventListener(
      type,
      (e) => {
        if (!e.isPrimary) return;
        if (type === 'pointermove') return move(e);
        // The button transaction already moves to its own, newer coordinates.
        cancelMove();
        if (type === 'pointerdown') {
          canvas.focus();
          canvas.setPointerCapture(e.pointerId);
        }
        mouse(e, type === 'pointerdown');
      },
      opts,
    );
  }
  canvas.addEventListener('contextmenu', (e) => e.preventDefault(), opts);
  canvas.addEventListener('pointercancel', release, opts);
  canvas.addEventListener('blur', release, opts);
  window.addEventListener('blur', release, opts);
  canvas.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault();
      flushMove();
      if (e.deltaY) session.wheel(true, -Math.round(e.deltaY), e.deltaMode);
      if (e.deltaX) session.wheel(false, Math.round(e.deltaX), e.deltaMode);
    },
    { ...opts, passive: false },
  );
  document.querySelector('#attention').addEventListener(
    'click',
    () => {
      canvas.focus();
      flushMove();
      const codes = ['ControlLeft', 'AltLeft', 'Delete'].map((n) => keys.get(n));
      for (const code of codes) session.key(code, true);
      for (const code of codes.reverse()) session.key(code, false);
    },
    opts,
  );
  canvas.focus();
  return () => {
    cancelMove();
    controller.abort();
    resize.disconnect();
  };
}
