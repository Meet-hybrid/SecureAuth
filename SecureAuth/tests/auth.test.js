/**
 * auth.test.js – Integration tests for authentication endpoints
 *
 * Uses supertest to fire real HTTP requests against the Express app
 * without starting a TCP server. A separate test database is used
 * so tests never touch production/development data.
 *
 * Run: npm test
 */

require('dotenv').config({ path: '.env.test' });

const request = require('supertest');
const mongoose = require('mongoose');
const app = require('../src/app');
const User = require('../src/models/User');

// ── Test fixtures ────────────────────────────────────────────
const testUser = {
  name: 'Test User',
  email: 'test@secureauth.dev',
  password: 'SecurePass1!',
  confirmPassword: 'SecurePass1!',
};

// ── Setup / teardown ─────────────────────────────────────────
beforeAll(async () => {
  await mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/secureauth_test');
});

afterAll(async () => {
  await mongoose.connection.dropDatabase();
  await mongoose.connection.close();
});

beforeEach(async () => {
  await User.deleteMany({});
});

// ── Helper ────────────────────────────────────────────────────
const registerUser = () =>
  request(app).post('/api/auth/register').send(testUser);

// ── Tests ─────────────────────────────────────────────────────

describe('POST /api/auth/register', () => {
  it('should register a new user and return 201 with access token', async () => {
    const res = await registerUser();
    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body.data.accessToken).toBeDefined();
    expect(res.body.data.user.password).toBeUndefined(); // never expose hash
  });

  it('should reject duplicate email with 409', async () => {
    await registerUser();
    const res = await registerUser();
    expect(res.status).toBe(409);
    expect(res.body.success).toBe(false);
  });

  it('should reject a weak password with 422', async () => {
    const res = await request(app).post('/api/auth/register').send({
      ...testUser,
      password: 'weak',
      confirmPassword: 'weak',
    });
    expect(res.status).toBe(422);
  });

  it('should reject mismatched confirmPassword with 422', async () => {
    const res = await request(app).post('/api/auth/register').send({
      ...testUser,
      confirmPassword: 'DifferentPass1!',
    });
    expect(res.status).toBe(422);
  });
});

describe('POST /api/auth/login', () => {
  beforeEach(async () => {
    await registerUser();
  });

  it('should login with correct credentials and return access token', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: testUser.email, password: testUser.password });

    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toBeDefined();
    expect(res.headers['set-cookie']).toBeDefined(); // refresh token cookie
  });

  it('should reject invalid password with 401', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: testUser.email, password: 'WrongPass1!' });

    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
  });

  it('should reject unknown email with 401', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'nobody@example.com', password: testUser.password });

    expect(res.status).toBe(401);
  });
});

describe('GET /api/auth/profile', () => {
  let accessToken;

  beforeEach(async () => {
    const res = await registerUser();
    accessToken = res.body.data.accessToken;
  });

  it('should return user profile with valid token', async () => {
    const res = await request(app)
      .get('/api/auth/profile')
      .set('Authorization', `Bearer ${accessToken}`);

    expect(res.status).toBe(200);
    expect(res.body.data.user.email).toBe(testUser.email);
  });

  it('should return 401 without a token', async () => {
    const res = await request(app).get('/api/auth/profile');
    expect(res.status).toBe(401);
  });

  it('should return 401 with a malformed token', async () => {
    const res = await request(app)
      .get('/api/auth/profile')
      .set('Authorization', 'Bearer not.a.real.token');

    expect(res.status).toBe(401);
  });
});

describe('POST /api/auth/logout', () => {
  let accessToken;

  beforeEach(async () => {
    const res = await registerUser();
    accessToken = res.body.data.accessToken;
  });

  it('should logout and clear the cookie', async () => {
    const res = await request(app)
      .post('/api/auth/logout')
      .set('Authorization', `Bearer ${accessToken}`);

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
  });
});

describe('Health check', () => {
  it('GET /health should return 200', async () => {
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('healthy');
  });
});
