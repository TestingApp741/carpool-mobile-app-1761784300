import express, { Request, Response, NextFunction } from 'express';
import http from 'http';
import { Server as SocketIOServer, Socket } from 'socket.io';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcrypt';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import rateLimit from 'express-rate-limit';
import Redis from 'ioredis';
import { v4 as uuidv4 } from 'uuid';

// --- Configuration & Constants ---

const JWT_SECRET = process.env.JWT_SECRET || 'supersecretjwtkey';
const PORT = process.env.PORT ? parseInt(process.env.PORT) : 4000;
const REDIS_URL = process.env.REDIS_URL || 'redis://localhost:6379';

// --- Initialize Redis Client for caching and pub/sub ---

const redis = new Redis(REDIS_URL);

// --- Express App Setup ---

const app = express();
const server = http.createServer(app);
const io = new SocketIOServer(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST'],
  },
});

// --- Middleware ---

app.use(cors());
app.use(helmet());
app.use(express.json());
app.use(morgan('combined'));

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
});
app.use('/api/', apiLimiter);

// --- In-memory Data Stores (for demo purposes, replace with DB) ---

interface User {
  id: string;
  email: string;
  passwordHash: string;
  name: string;
  socialProvider?: string;
  profilePhotoUrl?: string;
  vehicleInfo?: VehicleInfo;
  rating: number;
  ratingCount: number;
}

interface VehicleInfo {
  make: string;
  model: string;
  year: number;
  licensePlate: string;
}

interface RideOffer {
  id: string;
  driverId: string;
  origin: string;
  destination: string;
  date: string; // ISO date string
  time: string; // HH:mm format
  seatsAvailable: number;
  routeCoordinates: Array<{ lat: number; lng: number }>;
  createdAt: number;
}

interface RideRequest {
  id: string;
  passengerId: string;
  origin: string;
  destination: string;
  date: string;
  time: string;
  seatsNeeded: number;
  createdAt: number;
}

interface RideMatch {
  id: string;
  rideOfferId: string;
  rideRequestId: string;
  status: 'pending' | 'accepted' | 'declined' | 'completed' | 'cancelled';
  createdAt: number;
}

interface Message {
  id: string;
  chatId: string;
  senderId: string;
  content: string;
  timestamp: number;
}

interface Rating {
  id: string;
  raterId: string;
  rateeId: string;
  rideId: string;
  score: number; // 1-5
  comment?: string;
  createdAt: number;
}

const users = new Map<string, User>();
const rideOffers = new Map<string, RideOffer>();
const rideRequests = new Map<string, RideRequest>();
const rideMatches = new Map<string, RideMatch>();
const messages = new Map<string, Message[]>();
const ratings = new Map<string, Rating[]>();

// --- Utility Functions ---

function generateToken(userId: string): string {
  return jwt.sign({ userId }, JWT_SECRET, { expiresIn: '7d' });
}

function authenticateToken(req: Request, res: Response, next: NextFunction) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Missing token' });

  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    (req as any).userId = (payload as any).userId;
    next();
  });
}

async function hashPassword(password: string): Promise<string> {
  const saltRounds = 10;
  return await bcrypt.hash(password, saltRounds);
}

async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return await bcrypt.compare(password, hash);
}

// --- Routes ---

// Health check
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', timestamp: Date.now() });
});

// User Registration
app.post('/api/auth/register', async (req, res) => {
  const { email, password, name } = req.body;
  if (!email || !password || !name) {
    return res.status(400).json({ error: 'Missing required fields' });
  }
  if ([...users.values()].some(u => u.email === email)) {
    return res.status(409).json({ error: 'Email already registered' });
  }
  const passwordHash = await hashPassword(password);
  const userId = uuidv4();
  const newUser: User = {
    id: userId,
    email,
    passwordHash,
    name,
    rating: 0,
    ratingCount: 0,
  };
  users.set(userId, newUser);
  const token = generateToken(userId);
  res.status(201).json({ token, user: { id: userId, email, name } });
});

// User Login
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Missing email or password' });

  const user = [...users.values()].find(u => u.email === email);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });

  const valid = await verifyPassword(password, user.passwordHash);
  if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

  const token = generateToken(user.id);
  res.json({ token, user: { id: user.id, email: user.email, name: user.name } });
});

// Social Login (stub for OAuth providers)
app.post('/api/auth/social-login', (req, res) => {
  const { provider, token } = req.body;
  // In real implementation, verify token with provider's API
  if (!provider || !token) return res.status(400).json({ error: 'Missing provider or token' });

  // Simulate user info from provider
  const socialEmail = `socialuser_${provider}@example.com`;
  let user = [...users.values()].find(u => u.email === socialEmail);
  if (!user) {
    const userId = uuidv4();
    user = {
      id: userId,
      email: socialEmail,
      passwordHash: '',
      name: `Social User (${provider})`,
      socialProvider: provider,
      rating: 0,
      ratingCount: 0,
    };
    users.set(userId, user);
  }
  const jwtToken = generateToken(user.id);
  res.json({ token: jwtToken, user: { id: user.id, email: user.email, name: user.name } });
});

// Get User Profile
app.get('/api/users/me', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const user = users.get(userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const { passwordHash, ...userData } = user;
  res.json(userData);
});

// Update User Profile
app.put('/api/users/me', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const user = users.get(userId);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const { name, profilePhotoUrl, vehicleInfo } = req.body;
  if (name) user.name = name;
  if (profilePhotoUrl) user.profilePhotoUrl = profilePhotoUrl;
  if (vehicleInfo) user.vehicleInfo = vehicleInfo;

  users.set(userId, user);
  const { passwordHash, ...userData } = user;
  res.json(userData);
});

// Create Ride Offer
app.post('/api/rides/offers', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const { origin, destination, date, time, seatsAvailable, routeCoordinates } = req.body;
  if (!origin || !destination || !date || !time || !seatsAvailable || !routeCoordinates) {
    return res.status(400).json({ error: 'Missing required ride offer fields' });
  }
  const id = uuidv4();
  const newOffer: RideOffer = {
    id,
    driverId: userId,
    origin,
    destination,
    date,
    time,
    seatsAvailable,
    routeCoordinates,
    createdAt: Date.now(),
  };
  rideOffers.set(id, newOffer);
  res.status(201).json(newOffer);
});

// Create Ride Request
app.post('/api/rides/requests', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const { origin, destination, date, time, seatsNeeded } = req.body;
  if (!origin || !destination || !date || !time || !seatsNeeded) {
    return res.status(400).json({ error: 'Missing required ride request fields' });
  }
  const id = uuidv4();
  const newRequest: RideRequest = {
    id,
    passengerId: userId,
    origin,
    destination,
    date,
    time,
    seatsNeeded,
    createdAt: Date.now(),
  };
  rideRequests.set(id, newRequest);
  res.status(201).json(newRequest);
});

// Search Ride Offers (filter by origin, destination, date, time)
app.get('/api/rides/offers/search', authenticateToken, (req, res) => {
  const { origin, destination, date, time } = req.query;
  let results = [...rideOffers.values()];

  if (origin) {
    const originStr = (origin as string).toLowerCase();
    results = results.filter(r => r.origin.toLowerCase().includes(originStr));
  }
  if (destination) {
    const destStr = (destination as string).toLowerCase();
    results = results.filter(r => r.destination.toLowerCase().includes(destStr));
  }
  if (date) {
    results = results.filter(r => r.date === date);
  }
  if (time) {
    results = results.filter(r => r.time === time);
  }
  res.json(results);
});

// Search Ride Requests (filter by origin, destination, date, time)
app.get('/api/rides/requests/search', authenticateToken, (req, res) => {
  const { origin, destination, date, time } = req.query;
  let results = [...rideRequests.values()];

  if (origin) {
    const originStr = (origin as string).toLowerCase();
    results = results.filter(r => r.origin.toLowerCase().includes(originStr));
  }
  if (destination) {
    const destStr = (destination as string).toLowerCase();
    results = results.filter(r => r.destination.toLowerCase().includes(destStr));
  }
  if (date) {
    results = results.filter(r => r.date === date);
  }
  if (time) {
    results = results.filter(r => r.time === time);
  }
  res.json(results);
});

// Create Ride Match (driver or passenger initiates match)
app.post('/api/rides/matches', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const { rideOfferId, rideRequestId } = req.body;
  if (!rideOfferId || !rideRequestId) {
    return res.status(400).json({ error: 'Missing rideOfferId or rideRequestId' });
  }
  const offer = rideOffers.get(rideOfferId);
  const request = rideRequests.get(rideRequestId);
  if (!offer || !request) {
    return res.status(404).json({ error: 'Ride offer or request not found' });
  }
  // Basic validation: user must be either driver or passenger
  if (offer.driverId !== userId && request.passengerId !== userId) {
    return res.status(403).json({ error: 'User not authorized to create this match' });
  }
  const id = uuidv4();
  const newMatch: RideMatch = {
    id,
    rideOfferId,
    rideRequestId,
    status: 'pending',
    createdAt: Date.now(),
  };
  rideMatches.set(id, newMatch);
  res.status(201).json(newMatch);
});

// Update Ride Match Status (accept, decline, cancel, complete)
app.put('/api/rides/matches/:id/status', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const matchId = req.params.id;
  const { status } = req.body;
  if (!['pending', 'accepted', 'declined', 'completed', 'cancelled'].includes(status)) {
    return res.status(400).json({ error: 'Invalid status' });
  }
  const match = rideMatches.get(matchId);
  if (!match) return res.status(404).json({ error: 'Ride match not found' });

  const offer = rideOffers.get(match.rideOfferId);
  const request = rideRequests.get(match.rideRequestId);
  if (!offer || !request) return res.status(404).json({ error: 'Associated ride offer/request not found' });

  // Only driver or passenger can update status
  if (userId !== offer.driverId && userId !== request.passengerId) {
    return res.status(403).json({ error: 'User not authorized to update this match' });
  }

  match.status = status as RideMatch['status'];
  rideMatches.set(matchId, match);

  // Notify via socket.io
  io.to(offer.driverId).emit('rideMatchUpdate', match);
  io.to(request.passengerId).emit('rideMatchUpdate', match);

  res.json(match);
});

// Get Ride Matches for User
app.get('/api/rides/matches', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const matches = [...rideMatches.values()].filter(m => {
    const offer = rideOffers.get(m.rideOfferId);
    const request = rideRequests.get(m.rideRequestId);
    if (!offer || !request) return false;
    return offer.driverId === userId || request.passengerId === userId;
  });
  res.json(matches);
});

// Messaging between matched users

// Get chat messages for a ride match
app.get('/api/chats/:matchId/messages', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const matchId = req.params.matchId;
  const match = rideMatches.get(matchId);
  if (!match) return res.status(404).json({ error: 'Ride match not found' });

  const offer = rideOffers.get(match.rideOfferId);
  const request = rideRequests.get(match.rideRequestId);
  if (!offer || !request) return res.status(404).json({ error: 'Associated ride offer/request not found' });

  if (userId !== offer.driverId && userId !== request.passengerId) {
    return res.status(403).json({ error: 'User not authorized to access this chat' });
  }

  const chatMessages = messages.get(matchId) || [];
  res.json(chatMessages);
});

// Send message in chat
app.post('/api/chats/:matchId/messages', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const matchId = req.params.matchId;
  const { content } = req.body;
  if (!content) return res.status(400).json({ error: 'Message content required' });

  const match = rideMatches.get(matchId);
  if (!match) return res.status(404).json({ error: 'Ride match not found' });

  const offer = rideOffers.get(match.rideOfferId);
  const request = rideRequests.get(match.rideRequestId);
  if (!offer || !request) return res.status(404).json({ error: 'Associated ride offer/request not found' });

  if (userId !== offer.driverId && userId !== request.passengerId) {
    return res.status(403).json({ error: 'User not authorized to send messages in this chat' });
  }

  const newMessage: Message = {
    id: uuidv4(),
    chatId: matchId,
    senderId: userId,
    content,
    timestamp: Date.now(),
  };

  const chatMessages = messages.get(matchId) || [];
  chatMessages.push(newMessage);
  messages.set(matchId, chatMessages);

  // Emit real-time message event
  io.to(matchId).emit('newMessage', newMessage);

  res.status(201).json(newMessage);
});

// Rating and Review System

// Submit rating for a ride
app.post('/api/ratings', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const { rateeId, rideId, score, comment } = req.body;
  if (!rateeId || !rideId || !score) {
    return res.status(400).json({ error: 'Missing required rating fields' });
  }
  if (score < 1 || score > 5) {
    return res.status(400).json({ error: 'Score must be between 1 and 5' });
  }

  // Validate ride match exists
  const match = rideMatches.get(rideId);
  if (!match) return res.status(404).json({ error: 'Ride match not found' });

  // Validate user participated in ride
  const offer = rideOffers.get(match.rideOfferId);
  const request = rideRequests.get(match.rideRequestId);
  if (!offer || !request) return res.status(404).json({ error: 'Associated ride offer/request not found' });

  if (userId !== offer.driverId && userId !== request.passengerId) {
    return res.status(403).json({ error: 'User not authorized to rate this ride' });
  }
  if (rateeId !== offer.driverId && rateeId !== request.passengerId) {
    return res.status(400).json({ error: 'Ratee did not participate in this ride' });
  }
  if (rateeId === userId) {
    return res.status(400).json({ error: 'Cannot rate yourself' });
  }

  const newRating: Rating = {
    id: uuidv4(),
    raterId: userId,
    rateeId,
    rideId,
    score,
    comment,
    createdAt: Date.now(),
  };

  const userRatings = ratings.get(rateeId) || [];
  userRatings.push(newRating);
  ratings.set(rateeId, userRatings);

  // Update user's average rating
  const ratee = users.get(rateeId);
  if (ratee) {
    const totalScore = userRatings.reduce((acc, r) => acc + r.score, 0);
    ratee.ratingCount = userRatings.length;
    ratee.rating = totalScore / ratee.ratingCount;
    users.set(rateeId, ratee);
  }

  res.status(201).json(newRating);
});

// Get ratings for a user
app.get('/api/ratings/:userId', authenticateToken, (req, res) => {
  const userId = req.params.userId;
  const userRatings = ratings.get(userId) || [];
  res.json(userRatings);
});

// GPS Data Processing (stub endpoint for receiving GPS updates)
app.post('/api/gps/update', authenticateToken, (req, res) => {
  const userId = (req as any).userId;
  const { latitude, longitude, timestamp } = req.body;
  if (typeof latitude !== 'number' || typeof longitude !== 'number' || !timestamp) {
    return res.status(400).json({ error: 'Invalid GPS data' });
  }
  // In real implementation, store GPS data, update live tracking, etc.
  // For demo, just acknowledge
  res.json({ status: 'GPS data received', userId, latitude, longitude, timestamp });
});

// Notifications (stub)
app.post('/api/notifications/send', authenticateToken, (req, res) => {
  const { userId, message } = req.body;
  if (!userId || !message) return res.status(400).json({ error: 'Missing userId or message' });
  // In real implementation, send push notification or in-app notification
  res.json({ status: 'Notification sent', userId, message });
});

// Admin Dashboard APIs (basic user listing and reports stub)

app.get('/api/admin/users', authenticateToken, (req, res) => {
  // For demo, no admin auth check
  const allUsers = [...users.values()].map(u => ({
    id: u.id,
    email: u.email,
    name: u.name,
    rating: u.rating,
    ratingCount: u.ratingCount,
    socialProvider: u.socialProvider,
  }));
  res.json(allUsers);
});

// --- Socket.IO Real-time Communication ---

io.use((socket, next) => {
  const token = socket.handshake.auth.token;
  if (!token) {
    return next(new Error('Authentication error'));
  }
  jwt.verify(token, JWT_SECRET, (err, payload) => {
    if (err) return next(new Error('Authentication error'));
    (socket as any).userId = (payload as any).userId;
    next();
  });
});

io.on('connection', (socket: Socket) => {
  const userId = (socket as any).userId;

  // Join user-specific room for notifications
  socket.join(userId);

  // Join chat rooms for all matches user is part of
  const userMatches = [...rideMatches.values()].filter(m => {
    const offer = rideOffers.get(m.rideOfferId);
    const request = rideRequests.get(m.rideRequestId);
    if (!offer || !request) return false;
    return offer.driverId === userId || request.passengerId === userId;
  });
  userMatches.forEach(m => socket.join(m.id));

  socket.on('sendMessage', (data: { matchId: string; content: string }) => {
    const { matchId, content } = data;
    if (!content || !matchId) return;

    const match = rideMatches.get(matchId);
    if (!match) return;

    const offer = rideOffers.get(match.rideOfferId);
    const request = rideRequests.get(match.rideRequestId);
    if (!offer || !request) return;

    if (userId !== offer.driverId && userId !== request.passengerId) return;

    const newMessage: Message = {
      id: uuidv4(),
      chatId: matchId,
      senderId: userId,
      content,
      timestamp: Date.now(),
    };

    const chatMessages = messages.get(matchId) || [];
    chatMessages.push(newMessage);
    messages.set(matchId, chatMessages);

    io.to(matchId).emit('newMessage', newMessage);
  });

  socket.on('disconnect', () => {
    // Cleanup if needed
  });
});

// --- Start Server ---

server.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});