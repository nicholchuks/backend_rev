import bcrypt from "bcryptjs";
import { User } from "../models/User.js";
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefresh,
} from "../services/tokenService.js";
import { cookieOptions } from "../config/cookieOptions.js";

export const register = async (req, res) => {
  const { username, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);

  const newUser = await User.create({ username, password: hashed });
  res.json({ message: "User created", user: newUser });
};

export const login = async (req, res) => {
  const { username, password } = req.body;

  const user = await User.findOne({ username });
  if (!user) return res.status(401).json({ message: "Invalid credentials" });

  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(401).json({ message: "Invalid credentials" });

  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  user.refreshToken = refreshToken;
  await user.save();

  res.cookie("refreshToken", refreshToken, cookieOptions);

  res.json({ accessToken });
};

export const refresh = async (req, res) => {
  const token = req.cookies.refreshToken;
  if (!token) return res.status(401).json({ message: "No refresh token" });

  let decoded;
  try {
    decoded = verifyRefresh(token);
  } catch (e) {
    return res.status(403).json({ message: "Invalid refresh token" });
  }

  const user = await User.findById(decoded.id);
  if (!user || user.refreshToken !== token)
    return res.status(403).json({ message: "Token not valid" });

  const newAccessToken = generateAccessToken(user);

  res.json({ accessToken: newAccessToken });
};

export const logout = async (req, res) => {
  const token = req.cookies.refreshToken;
  if (token) {
    const user = await User.findOne({ refreshToken: token });
    if (user) {
      user.refreshToken = null;
      await user.save();
    }
  }

  res.clearCookie("refreshToken", cookieOptions);
  res.json({ message: "Logged out" });
};
