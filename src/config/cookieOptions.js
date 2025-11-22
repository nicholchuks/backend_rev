export const cookieOptions = {
  httpOnly: true,
  sameSite: "strict",
  secure: false, // true in production with HTTPS
  maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
};
