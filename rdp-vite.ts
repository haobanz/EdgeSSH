import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { Plugin } from 'vite';

export const rdpPackage = '@devolutions/iron-remote-desktop-rdp';

// The pinned distribution inlines Wasm as a data URL and calls the browser WebSocket
// constructor directly. Scope the adapter to this one module, including during dev.
export function ironRdp(): Plugin {
  const file = createRequire(import.meta.url).resolve(rdpPackage);
  const source = readFileSync(file, 'utf8');
  const match = source.match(/"data:application\/wasm;base64,([A-Za-z0-9+/=]+)"/);
  if (!match || source.split('new WebSocket(').length !== 3)
    throw Error('Review the IronRDP adapter before upgrading');
  const bytes = Buffer.from(match[1], 'base64');
  const fileName = 'rdp/iron-' + createHash('sha256').update(bytes).digest('hex').slice(0, 16) + '.wasm';
  return {
    name: 'edgessh-rdp',
    enforce: 'pre',
    transform(_, id) {
      // Vite appends a dependency version query in dev. Apply the same socket
      // adapter and external Wasm URL to that import as to the production build.
      if (id !== file && !id.startsWith(file + '?v=')) return;
      return (
        "import { RdpSocket as WebSocket } from '/src/rdp/socket.mjs';\n" +
        source.replace(match[0], JSON.stringify('/' + fileName))
      );
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName, source: bytes });
    },
    configureServer(server) {
      server.middlewares.use('/' + fileName, (_, res) => {
        res.setHeader('Content-Type', 'application/wasm');
        res.end(bytes);
      });
    },
  };
}
