const crypto = require("crypto");
const fs = require("fs/promises");
const path = require("path");
const util = require("util");

const bcrypt = require("bcryptjs");
const express = require("express");
const helmet = require("helmet");
const morgan = require("morgan");
const multer = require("multer");
const session = require("express-session");

const scryptAsync = util.promisify(crypto.scrypt);

const app = express();
const PORT = Number(process.env.PORT || 3000);

const DATA_DIR = path.join(__dirname, "data");
const MEDIA_DIR = path.join(DATA_DIR, "media");
const CONFIG_PATH = path.join(DATA_DIR, "config.json");
const METADATA_PATH = path.join(DATA_DIR, "metadata.json");

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 150 * 1024 * 1024, // 150MB per file
    files: 20,
  },
});

function base64(buffer) {
  return buffer.toString("base64");
}

function fromBase64(value) {
  return Buffer.from(value, "base64");
}

async function ensureStorage() {
  await fs.mkdir(MEDIA_DIR, { recursive: true });

  try {
    await fs.access(CONFIG_PATH);
  } catch {
    await writeJson(CONFIG_PATH, { initialized: false });
  }

  try {
    await fs.access(METADATA_PATH);
  } catch {
    await writeJson(METADATA_PATH, []);
  }
}

async function readJson(filePath, fallback) {
  try {
    const raw = await fs.readFile(filePath, "utf8");
    return JSON.parse(raw);
  } catch (error) {
    if (error.code === "ENOENT") {
      return fallback;
    }
    throw error;
  }
}

async function writeJson(filePath, value) {
  await fs.writeFile(filePath, JSON.stringify(value, null, 2), "utf8");
}

function encryptBuffer(plainBuffer, keyBuffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  const encrypted = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    iv: base64(iv),
    tag: base64(tag),
    ciphertext: base64(encrypted),
  };
}

function decryptBuffer(encryptedPayload, keyBuffer) {
  const iv = fromBase64(encryptedPayload.iv);
  const tag = fromBase64(encryptedPayload.tag);
  const encrypted = fromBase64(encryptedPayload.ciphertext);
  const decipher = crypto.createDecipheriv("aes-256-gcm", keyBuffer, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(encrypted), decipher.final()]);
}

async function deriveWrappingKey(password, saltBase64) {
  const salt = fromBase64(saltBase64);
  return scryptAsync(password, salt, 32);
}

async function createVaultConfig(password) {
  const passwordHash = await bcrypt.hash(password, 12);
  const keySalt = base64(crypto.randomBytes(16));
  const wrappingKey = await deriveWrappingKey(password, keySalt);
  const vaultKey = crypto.randomBytes(32);
  const wrappedVaultKey = encryptBuffer(vaultKey, wrappingKey);

  return {
    config: {
      initialized: true,
      passwordHash,
      keySalt,
      wrappedVaultKey,
      createdAt: new Date().toISOString(),
    },
    vaultKey,
  };
}

async function unwrapVaultKey(config, password) {
  const wrappingKey = await deriveWrappingKey(password, config.keySalt);
  return decryptBuffer(config.wrappedVaultKey, wrappingKey);
}

function requireAuth(req, res, next) {
  if (!req.session?.vaultKey) {
    return res.status(401).json({ error: "Not authenticated" });
  }

  try {
    const vaultKey = fromBase64(req.session.vaultKey);
    if (vaultKey.length !== 32) {
      return res.status(401).json({ error: "Invalid session" });
    }
    req.vaultKey = vaultKey;
    return next();
  } catch {
    return res.status(401).json({ error: "Invalid session" });
  }
}

function isMediaMime(mimeType) {
  return mimeType?.startsWith("image/") || mimeType?.startsWith("video/");
}

function sendBufferWithRange(req, res, buffer, mimeType) {
  const total = buffer.length;
  const range = req.headers.range;
  res.setHeader("Accept-Ranges", "bytes");

  if (!range) {
    res.setHeader("Content-Type", mimeType);
    res.setHeader("Content-Length", total);
    return res.status(200).send(buffer);
  }

  const match = /^bytes=(\d*)-(\d*)$/.exec(range);
  if (!match) {
    res.setHeader("Content-Range", `bytes */${total}`);
    return res.status(416).end();
  }

  const start = match[1] ? Number(match[1]) : 0;
  const end = match[2] ? Number(match[2]) : total - 1;

  if (Number.isNaN(start) || Number.isNaN(end) || start > end || end >= total) {
    res.setHeader("Content-Range", `bytes */${total}`);
    return res.status(416).end();
  }

  const chunk = buffer.subarray(start, end + 1);
  res.status(206);
  res.setHeader("Content-Type", mimeType);
  res.setHeader("Content-Length", chunk.length);
  res.setHeader("Content-Range", `bytes ${start}-${end}/${total}`);
  return res.send(chunk);
}

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        imgSrc: ["'self'", "data:", "blob:"],
        mediaSrc: ["'self'", "blob:"],
        styleSrc: ["'self'"],
        scriptSrc: ["'self'"],
      },
    },
  })
);
app.use(morgan("dev"));
app.use(express.json({ limit: "1mb" }));
app.use(
  session({
    secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "strict",
      secure: process.env.NODE_ENV === "production",
      maxAge: 8 * 60 * 60 * 1000,
    },
  })
);

app.get("/api/state", async (req, res, next) => {
  try {
    const config = await readJson(CONFIG_PATH, { initialized: false });
    return res.json({
      initialized: Boolean(config.initialized),
      authenticated: Boolean(req.session?.vaultKey),
    });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/setup", async (req, res, next) => {
  try {
    const { password } = req.body;
    if (!password || typeof password !== "string" || password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters." });
    }

    const existingConfig = await readJson(CONFIG_PATH, { initialized: false });
    if (existingConfig.initialized) {
      return res.status(409).json({ error: "Vault already initialized." });
    }

    const { config, vaultKey } = await createVaultConfig(password);
    await writeJson(CONFIG_PATH, config);
    req.session.vaultKey = base64(vaultKey);
    return res.status(201).json({ ok: true });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/login", async (req, res, next) => {
  try {
    const { password } = req.body;
    if (!password || typeof password !== "string") {
      return res.status(400).json({ error: "Password is required." });
    }

    const config = await readJson(CONFIG_PATH, { initialized: false });
    if (!config.initialized) {
      return res.status(400).json({ error: "Vault is not initialized yet." });
    }

    const isValidPassword = await bcrypt.compare(password, config.passwordHash);
    if (!isValidPassword) {
      return res.status(401).json({ error: "Invalid password." });
    }

    const vaultKey = await unwrapVaultKey(config, password);
    req.session.vaultKey = base64(vaultKey);
    return res.json({ ok: true });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/logout", (req, res) => {
  req.session.destroy(() => {
    res.status(204).end();
  });
});

app.get("/api/media", requireAuth, async (req, res, next) => {
  try {
    const items = await readJson(METADATA_PATH, []);
    items.sort((a, b) => new Date(b.uploadedAt) - new Date(a.uploadedAt));

    return res.json({
      items: items.map((item) => ({
        ...item,
        contentUrl: `/api/media/${item.id}/content`,
      })),
    });
  } catch (error) {
    return next(error);
  }
});

app.post("/api/media", requireAuth, upload.array("files", 20), async (req, res, next) => {
  try {
    const files = req.files || [];
    if (files.length === 0) {
      return res.status(400).json({ error: "Please attach at least one image or video." });
    }

    const metadata = await readJson(METADATA_PATH, []);
    const newItems = [];

    for (const file of files) {
      if (!isMediaMime(file.mimetype)) {
        return res.status(400).json({
          error: `Unsupported file type: ${file.mimetype || "unknown"}. Upload photos/videos only.`,
        });
      }

      const encryptedPayload = encryptBuffer(file.buffer, req.vaultKey);
      const id = crypto.randomUUID();
      const storedFilename = `${id}.bin`;
      const encryptedBinary = fromBase64(encryptedPayload.ciphertext);

      await fs.writeFile(path.join(MEDIA_DIR, storedFilename), encryptedBinary);

      const item = {
        id,
        originalName: file.originalname,
        mimeType: file.mimetype,
        size: file.size,
        uploadedAt: new Date().toISOString(),
        storedFilename,
        iv: encryptedPayload.iv,
        tag: encryptedPayload.tag,
      };
      metadata.push(item);
      newItems.push(item);
    }

    await writeJson(METADATA_PATH, metadata);
    return res.status(201).json({
      items: newItems.map((item) => ({
        ...item,
        contentUrl: `/api/media/${item.id}/content`,
      })),
    });
  } catch (error) {
    return next(error);
  }
});

app.get("/api/media/:id/content", requireAuth, async (req, res, next) => {
  try {
    const metadata = await readJson(METADATA_PATH, []);
    const item = metadata.find((entry) => entry.id === req.params.id);
    if (!item) {
      return res.status(404).json({ error: "File not found." });
    }

    const encryptedBinary = await fs.readFile(path.join(MEDIA_DIR, item.storedFilename));
    const decrypted = decryptBuffer(
      {
        iv: item.iv,
        tag: item.tag,
        ciphertext: base64(encryptedBinary),
      },
      req.vaultKey
    );

    return sendBufferWithRange(req, res, decrypted, item.mimeType);
  } catch (error) {
    return next(error);
  }
});

app.delete("/api/media/:id", requireAuth, async (req, res, next) => {
  try {
    const metadata = await readJson(METADATA_PATH, []);
    const index = metadata.findIndex((entry) => entry.id === req.params.id);
    if (index === -1) {
      return res.status(404).json({ error: "File not found." });
    }

    const [item] = metadata.splice(index, 1);
    await writeJson(METADATA_PATH, metadata);
    await fs.unlink(path.join(MEDIA_DIR, item.storedFilename)).catch(() => {});
    return res.status(204).end();
  } catch (error) {
    return next(error);
  }
});

app.use(express.static(path.join(__dirname, "public")));

app.use((req, res) => {
  if (req.path.startsWith("/api/")) {
    return res.status(404).json({ error: "Endpoint not found." });
  }
  return res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.use((error, req, res, next) => {
  if (error instanceof multer.MulterError) {
    if (error.code === "LIMIT_FILE_SIZE") {
      return res.status(400).json({ error: "One or more files exceed the 150MB limit." });
    }
    return res.status(400).json({ error: error.message });
  }

  // eslint-disable-next-line no-console
  console.error(error);
  if (res.headersSent) {
    return next(error);
  }
  return res.status(500).json({ error: "Internal server error." });
});

async function start() {
  await ensureStorage();
  app.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`Secret Vault app running on http://localhost:${PORT}`);
  });
}

start().catch((error) => {
  // eslint-disable-next-line no-console
  console.error("Failed to start app:", error);
  process.exit(1);
});
