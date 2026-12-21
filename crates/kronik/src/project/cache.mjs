import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

export default {
  plugins: [{
    name: 'kronik-build-input',
    generateBundle(_, bundle) {
      const files = Object.values(bundle);
      if (files.length !== 1 || !files[0].isEntry) return;
      const input = createHash('sha256')
        .update(process.env.KRONIK_BUILD_OPTIONS)
        .update(files[0].code)
        .digest('hex');
      writeFileSync(process.env.KRONIK_BUILD_INPUT, input);
      if (input === process.env.KRONIK_BUILD_PREVIOUS) process.exit(0);
    },
  }],
};
