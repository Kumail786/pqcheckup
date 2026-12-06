class Hasher {
  createHashKey(input: string): string {
    return input;
  }
}
const algorithm = "AES-256-GCM";
const jwtOptions = { algorithm: process.env.JWT_ALG };
const sign = (data: string) => data;
export { Hasher, algorithm, jwtOptions, sign };
