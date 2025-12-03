import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import axios from 'axios';
import path from 'path';
import { fileURLToPath } from 'url';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());

// Serve static frontend
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
app.use(express.static(path.join(__dirname, 'public')));

// --- Mongoose models ---
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true, required: true },
  passwordHash: String,
  createdAt: { type: Date, default: Date.now }
});
const User = mongoose.model('User', userSchema);

const tripSchema = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  from: String,
  to: String,
  createdAt: { type: Date, default: Date.now },
  route: Object
});
const Trip = mongoose.model('Trip', tripSchema);

// Connect to MongoDB
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/tripplanner';
mongoose.connect(MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true
}).then(() => console.log('MongoDB connected'))
  .catch(err => console.error('MongoDB error', err));

// --- Auth helpers ---
const JWT_SECRET = process.env.JWT_SECRET || 'secret-dev-token';
async function hashPassword(password) {
  const saltRounds = 10;
  return bcrypt.hash(password, saltRounds);
}
async function comparePassword(password, hash) {
  return bcrypt.compare(password, hash);
}
function generateToken(user) {
  return jwt.sign({ id: user._id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'missing token' });
  const token = auth.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    res.status(401).json({ error: 'invalid token' });
  }
}

// --- Google API helpers ---
async function fetchDirections(from, to) {
  const key = process.env.GOOGLE_MAPS_API_KEY;
  if (!key) return null;
  const url = `https://maps.googleapis.com/maps/api/directions/json`;
  const params = {
    origin: from,
    destination: to,
    key,
    mode: 'driving',
    units: 'metric',
    departure_time: 'now'
  };
  const res = await axios.get(url, { params });
  if (res.data.status !== 'OK') return { error: res.data.status, raw: res.data };
  return res.data;
}

async function fetchDistanceMatrix(origins, destinations) {
  const key = process.env.GOOGLE_MAPS_API_KEY;
  if (!key) return null;
  const url = `https://maps.googleapis.com/maps/api/distancematrix/json`;
  const params = {
    origins,
    destinations,
    key,
    mode: 'driving',
    departure_time: 'now',
    traffic_model: 'best_guess'
  };
  const res = await axios.get(url, { params });
  return res.data;
}

// --- Auth routes ---
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'email and password required' });

    const existing = await User.findOne({ email });
    if (existing) return res.status(400).json({ error: 'email already used' });

    const passwordHash = await hashPassword(password);
    const user = new User({ name, email, passwordHash });
    await user.save();

    const token = generateToken(user);
    res.json({ token, user: { id: user._id, name: user.name, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: 'invalid credentials' });

    const ok = await comparePassword(password, user.passwordHash);
    if (!ok) return res.status(400).json({ error: 'invalid credentials' });

    const token = generateToken(user);
    res.json({ token, user: { id: user._id, name: user.name, email: user.email } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

// --- Plan trip + save trip routes ---
app.post('/api/plan-trip', authMiddleware, async (req, res) => {
  try {
    const { from, to, save } = req.body;
    if (!from || !to) return res.status(400).json({ error: 'from and to required' });

    const directions = await fetchDirections(from, to);

    let summary;
    if (!directions || directions.error) {
      const distanceKm = Math.floor(Math.random() * 200) + 20;
      const timeHr = (distanceKm / 50).toFixed(1);
      summary = {
        route: `${from} → ${to}`,
        distance: `${distanceKm} km`,
        time: `${timeHr} hrs`,
        directions: null
      };
    } else {
      const leg = directions.routes[0].legs[0];
      summary = {
        route: `${leg.start_address} → ${leg.end_address}`,
        distance: leg.distance.text,
        time: leg.duration_in_traffic ? leg.duration_in_traffic.text : leg.duration.text,
        directions
      };
    }

    // Save if requested
    let tripDoc = null;
    if (save) {
      const trip = new Trip({ user: req.user.id, from, to, route: summary });
      tripDoc = await trip.save();
    }

    res.json({ tripId: tripDoc ? tripDoc._id : null, summary });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

// List saved trips (user)
app.get('/api/trips', authMiddleware, async (req, res) => {
  const trips = await Trip.find({ user: req.user.id }).sort({ createdAt: -1 }).limit(100);
  res.json(trips);
});

// Delete trip
app.delete('/api/trips/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const t = await Trip.findOneAndDelete({ _id: id, user: req.user.id });
  if (!t) return res.status(404).json({ error: 'not found' });
  res.json({ success: true });
});

// Distance Matrix / ETA endpoint
app.get('/api/eta', async (req, res) => {
  try {
    const { from, to } = req.query;
    if (!from || !to) return res.status(400).json({ error: 'from & to required' });
    const dm = await fetchDistanceMatrix(from, to);
    res.json(dm);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

// SPA fallback
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server listening on port ${PORT}`));
