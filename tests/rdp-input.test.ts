import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { bindInputs } from '../frontend/src/rdp/input.mjs';

function desktop(t: TestContext) {
  let id = 0;
  const frames = new Map<number, () => void>();
  function tick() {
    const callbacks = [...frames.values()];
    frames.clear();
    for (const callback of callbacks) callback();
  }
  const window = new EventTarget();
  const attention = new EventTarget();
  const mocks = {
    window,
    document: { querySelector: () => attention },
    ResizeObserver: class {
      observe() {}
      disconnect() {}
    },
    requestAnimationFrame(callback: () => void) {
      frames.set(id, callback);
      return id++;
    },
    cancelAnimationFrame: (handle: number) => frames.delete(handle),
  };
  Object.assign(globalThis, mocks);
  t.after(() => {
    for (const name of Object.keys(mocks)) Reflect.deleteProperty(globalThis, name);
  });
  const canvas = Object.assign(new EventTarget(), {
    parentElement: { clientWidth: 200, clientHeight: 100 },
    style: {},
    focus() {},
    setPointerCapture() {},
    getBoundingClientRect: t.mock.fn(() => ({ left: 10, top: 20, width: 200, height: 100 })),
  });
  const calls: unknown[][] = [];
  const session = {
    mouse: (x: number, y: number, down?: boolean, button?: number) =>
      calls.push(down === undefined ? ['move', x, y] : ['button', x, y, down, button]),
    key: (...args: unknown[]) => calls.push(['key', ...args]),
    wheel: (...args: unknown[]) => calls.push(['wheel', ...args]),
    release: () => calls.push(['release']),
  };
  const unbind = bindInputs(canvas, session, 100, 50);
  function pointer(x: number, type = 'pointermove') {
    canvas.dispatchEvent(
      Object.assign(new Event(type), {
        isPrimary: true,
        pointerId: 1,
        button: 0,
        clientX: 10 + 2 * x,
        clientY: 30,
      }),
    );
  }
  return { canvas, window, calls, pointer, tick, frames, unbind };
}

test('RDP 首次移动立即发送，持续移动只处理每帧最新位置，空闲后恢复即时发送', (t) => {
  const { canvas, calls, pointer, tick, frames } = desktop(t);
  pointer(0);
  assert.deepEqual(calls, [['move', 0, 5]]);
  for (let end = 20; end <= 80; end += 20) {
    for (let x = end - 19; x <= end; x++) pointer(x);
    assert.equal(frames.size, 1);
    tick();
    assert.deepEqual(calls.at(-1), ['move', end, 5]);
  }
  assert.equal(calls.length, 5);
  assert.equal(canvas.getBoundingClientRect.mock.callCount(), 5);
  tick();
  assert.equal(frames.size, 0);
  pointer(90);
  assert.deepEqual(calls.at(-1), ['move', 90, 5]);
});

test('RDP 按远端整像素去重，按下与拖拽释放使用最新坐标且不回跳', (t) => {
  const { calls, pointer, tick } = desktop(t);
  pointer(2);
  pointer(2.4);
  tick();
  pointer(3);
  pointer(4, 'pointerdown');
  pointer(5);
  pointer(6);
  pointer(110, 'pointerup');
  pointer(111);
  pointer(111, 'pointerdown');
  pointer(111, 'pointerup');
  tick();
  assert.deepEqual(calls, [
    ['move', 2, 5],
    ['button', 4, 5, true, 0],
    ['move', 5, 5],
    ['button', 99, 5, false, 0],
    ['button', 99, 5, true, 0],
    ['button', 99, 5, false, 0],
  ]);
});

test('RDP 在滚轮与按键前立即补发最新位置', (t) => {
  const { canvas, calls, pointer, tick } = desktop(t);
  pointer(1);
  pointer(2);
  canvas.dispatchEvent(Object.assign(new Event('wheel'), { deltaY: 3, deltaMode: 0 }));
  pointer(4);
  pointer(5);
  canvas.dispatchEvent(Object.assign(new Event('keydown'), { code: 'KeyA' }));
  assert.deepEqual(calls, [
    ['move', 1, 5],
    ['move', 2, 5],
    ['wheel', true, -3, 0],
    ['move', 4, 5],
    ['move', 5, 5],
    ['key', 0x1e, true],
  ]);
  tick();
  assert.equal(calls.length, 6);
});

test('RDP 失焦、取消及解绑均清除待发移动', (t) => {
  const { canvas, window, calls, pointer, tick, frames, unbind } = desktop(t);
  for (const [target, type] of [[canvas, 'blur'], [window, 'blur'], [canvas, 'pointercancel']] as const) {
    pointer(1);
    pointer(2);
    target.dispatchEvent(new Event(type));
    assert.equal(frames.size, 0);
    tick();
    assert.deepEqual(calls.splice(0), [['move', 1, 5], ['release']]);
  }
  pointer(1);
  pointer(2);
  unbind();
  pointer(3);
  tick();
  assert.deepEqual(calls, [['move', 1, 5]]);
});
