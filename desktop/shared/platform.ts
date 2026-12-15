// The control plane stores platform names in its own vocabulary ("windows",
// "macos", "linux", "android", "ios"); Node reports "win32" and "darwin".
export type ApiPlatform = 'windows' | 'macos' | 'linux' | 'android' | 'ios';

export function apiPlatform(platform: NodeJS.Platform | string): ApiPlatform {
  switch (platform) {
    case 'win32':
      return 'windows';
    case 'darwin':
      return 'macos';
    case 'linux':
    case 'android':
    case 'ios':
      return platform;
    default:
      throw new Error(`Unsupported platform for device registration: ${platform}`);
  }
}
