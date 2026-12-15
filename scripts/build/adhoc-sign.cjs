// electron-builder afterPack hook. Without a Developer ID certificate the app
// would ship with the broken signature left over from the stock Electron bundle,
// and Apple silicon refuses that as "damaged". An ad-hoc signature makes it
// valid. With a certificate, electron-builder signs over this one afterwards.
const { execFileSync } = require('node:child_process');
const path = require('node:path');

exports.default = async function adhocSign(context) {
  if (context.electronPlatformName !== 'darwin') return;
  const app = path.join(context.appOutDir, `${context.packager.appInfo.productFilename}.app`);
  execFileSync('codesign', ['--force', '--deep', '--sign', '-', app], { stdio: 'inherit' });
  execFileSync('codesign', ['--verify', '--deep', '--strict', app], { stdio: 'inherit' });
};
