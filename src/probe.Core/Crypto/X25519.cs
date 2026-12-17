using System;
using System.Security.Cryptography;

namespace probe.Core
{
    /// <summary>
    /// RFC 7748 X25519 scalar multiplication over Curve25519.
    ///
    /// Field arithmetic uses fixed-size 16-bit limbs (the TweetNaCl approach) with constant-time
    /// conditional swap, removing the value-size-dependent timing side-channel of a BigInteger
    /// implementation. The scalar multiplication always runs the full 255-step Montgomery ladder.
    /// </summary>
    public static class X25519
    {
        /// <summary>The RFC 7748 base point u-coordinate (9).</summary>
        private static readonly byte[] BasePoint = CreateBasePoint();

        /// <summary>The field element 121665 (a24 in the Montgomery ladder).</summary>
        private static readonly long[] A24 = CreateA24();

        private static byte[] CreateBasePoint()
        {
            byte[] basePoint = new byte[32];
            basePoint[0] = 9;
            return basePoint;
        }

        private static long[] CreateA24()
        {
            long[] a24 = new long[16];
            a24[0] = 121665;
            return a24;
        }

        /// <summary>Generates a 32-byte private scalar using the OS cryptographic RNG.</summary>
        public static byte[] GeneratePrivateKey()
        {
            byte[] key = new byte[32];
            RandomNumberGenerator.Fill(key);
            return key;
        }

        /// <summary>Computes the public key for a 32-byte private scalar.</summary>
        public static byte[] GetPublicKey(ReadOnlySpan<byte> privateKey)
        {
            return ScalarMult(privateKey, BasePoint);
        }

        /// <summary>
        /// Performs RFC 7748 X25519 scalar multiplication. Accepts a 32-byte scalar and a
        /// 32-byte little-endian u-coordinate, returning the 32-byte little-endian result.
        /// </summary>
        public static byte[] ScalarMult(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> uCoordinate)
        {
            if (scalar.Length != 32)
            {
                throw new ArgumentException("X25519 scalar must be 32 bytes.", nameof(scalar));
            }

            if (uCoordinate.Length != 32)
            {
                throw new ArgumentException("X25519 u-coordinate must be 32 bytes.", nameof(uCoordinate));
            }

            // Clamp the scalar (RFC 7748 section 5).
            byte[] k = scalar.ToArray();
            k[0] &= 248;
            k[31] &= 127;
            k[31] |= 64;

            // Mask the most significant bit of the u-coordinate (RFC 7748 section 5).
            byte[] u = uCoordinate.ToArray();
            u[31] &= 0x7f;

            // Unpack the u-coordinate into a field element.
            long[] x = new long[16];
            for (int i = 0; i < 16; i++)
            {
                x[i] = u[2 * i] + ((long)u[2 * i + 1] << 8);
            }

            x[15] &= 0x7fff;

            // Montgomery ladder (RFC 7748 section 5), constant-time cswap each step.
            long[] a = new long[16];
            long[] b = new long[16];
            long[] c = new long[16];
            long[] d = new long[16];
            long[] e = new long[16];
            long[] f = new long[16];
            Array.Copy(x, b, 16);
            a[0] = 1;
            d[0] = 1;

            for (int i = 254; i >= 0; i--)
            {
                long bit = (k[i >> 3] >> (i & 7)) & 1;
                Cswap(a, b, bit);
                Cswap(c, d, bit);
                FeAdd(e, a, c);
                FeSub(a, a, c);
                FeAdd(c, b, d);
                FeSub(b, b, d);
                FeSquare(d, e);
                FeSquare(f, a);
                FeMul(a, c, a);
                FeMul(c, b, e);
                FeAdd(e, a, c);
                FeSub(a, a, c);
                FeSquare(b, a);
                FeSub(c, d, f);
                FeMul(a, c, A24);
                FeAdd(a, a, d);
                FeMul(c, c, a);
                FeMul(a, d, f);
                FeMul(d, b, x);
                FeSquare(b, e);
                Cswap(a, b, bit);
                Cswap(c, d, bit);
            }

            // result = x2 / z2 = a * c^-1
            FeInvert(d, c);
            FeMul(a, a, d);

            return FePack(a);
        }

        /// <summary>Constant-time conditional swap of two field elements when bit != 0.</summary>
        private static void Cswap(long[] p, long[] q, long bit)
        {
            long mask = ~(bit - 1);
            for (int i = 0; i < 16; i++)
            {
                long t = mask & (p[i] ^ q[i]);
                p[i] ^= t;
                q[i] ^= t;
            }
        }

        private static void FeAdd(long[] o, long[] a, long[] b)
        {
            for (int i = 0; i < 16; i++)
            {
                o[i] = a[i] + b[i];
            }
        }

        private static void FeSub(long[] o, long[] a, long[] b)
        {
            for (int i = 0; i < 16; i++)
            {
                o[i] = a[i] - b[i];
            }
        }

        private static void FeSquare(long[] o, long[] a)
        {
            FeMul(o, a, a);
        }

        private static void FeMul(long[] o, long[] a, long[] b)
        {
            long[] t = new long[31];
            for (int i = 0; i < 16; i++)
            {
                for (int j = 0; j < 16; j++)
                {
                    t[i + j] += a[i] * b[j];
                }
            }

            // Fold the high limbs: 2^256 ≡ 38 (mod 2^255 - 19).
            for (int i = 0; i < 15; i++)
            {
                t[i] += 38 * t[i + 16];
            }

            for (int i = 0; i < 16; i++)
            {
                o[i] = t[i];
            }

            FeCarry(o);
            FeCarry(o);
        }

        /// <summary>Carry propagation and reduction over signed 16-bit limbs (TweetNaCl car25519).</summary>
        private static void FeCarry(long[] o)
        {
            for (int i = 0; i < 16; i++)
            {
                o[i] += 1L << 16;
                long c = o[i] >> 16;
                if (i < 15)
                {
                    o[i + 1] += c - 1;
                }
                else
                {
                    o[0] += 38 * (c - 1);
                }

                o[i] -= c << 16;
            }
        }

        /// <summary>Field inversion via a^(p-2) using a fixed 254-step square-and-multiply chain.</summary>
        private static void FeInvert(long[] o, long[] a)
        {
            long[] c = (long[])a.Clone();
            for (int i = 253; i >= 0; i--)
            {
                FeSquare(c, c);
                if (i != 2 && i != 4)
                {
                    FeMul(c, c, a);
                }
            }

            Array.Copy(c, o, 16);
        }

        /// <summary>Reduces a field element mod p and packs it to 32 little-endian bytes (TweetNaCl pack25519).</summary>
        private static byte[] FePack(long[] n)
        {
            long[] t = (long[])n.Clone();
            FeCarry(t);
            FeCarry(t);
            FeCarry(t);

            for (int j = 0; j < 2; j++)
            {
                long[] m = new long[16];
                m[0] = t[0] - 0xffed;
                for (int i = 1; i < 15; i++)
                {
                    m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                    m[i - 1] &= 0xffff;
                }

                m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
                long borrow = (m[15] >> 16) & 1;
                m[14] &= 0xffff;
                Cswap(t, m, 1 - borrow);
            }

            byte[] o = new byte[32];
            for (int i = 0; i < 16; i++)
            {
                o[2 * i] = (byte)(t[i] & 0xff);
                o[2 * i + 1] = (byte)(t[i] >> 8);
            }

            return o;
        }
    }
}
