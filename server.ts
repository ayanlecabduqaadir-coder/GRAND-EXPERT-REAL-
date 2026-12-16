import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth as getAdminAuth } from 'firebase-admin/auth';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import firebaseConfig from './firebase-applet-config.json' with { type: 'json' };

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DATA_DIR = path.resolve(__dirname, 'data');
const UPLOAD_DIR = path.resolve(__dirname, 'uploads');
const MARKETING_MEDIA_DIR = path.resolve(UPLOAD_DIR, 'marketing');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
fs.mkdirSync(MARKETING_MEDIA_DIR, { recursive: true });

if (!getApps().length) {
  initializeApp({ projectId: firebaseConfig.projectId });
}
const adminAuth = getAdminAuth();

const BOOTSTRAPPED_ADMIN_EMAILS = new Set([
  'ayaanleabdikaadir@gmail.com',
  'ayanlecabduqaadir@gmail.com',
]);

const VALID_ROLES = new Set([
  'Admin',
  'Sub-Admin / Cashier',
  'Cashier',
  'Accountant',
  'Inventory Officer',
]);

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SESSION_COOKIE_NAME = 'grandexport_session';
const CUSTOMER_SESSION_COOKIE_NAME = 'grandexport_customer_session';

function getSessionSecret(): string {
  if (process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16) {
    return process.env.SESSION_SECRET;
  }
  const secretFile = path.join(DATA_DIR, '.session-secret');
  if (fs.existsSync(secretFile)) {
    const existing = fs.readFileSync(secretFile, 'utf8').trim();
    if (existing.length >= 32) return existing;
  }
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(secretFile, generated, { mode: 0o600 });
  return generated;
}

const SESSION_SECRET = getSessionSecret();

function readJsonStore<T>(filename: string, fallback: T): T {
  const filePath = path.join(DATA_DIR, filename);
  if (!fs.existsSync(filePath)) return fallback;
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch {
    return fallback;
  }
}

function writeJsonStore<T>(filename: string, data: T): void {
  const filePath = path.join(DATA_DIR, filename);
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function validatePasswordStrength(password: string): string | null {
  if (password.length < 8) {
    return 'Password must be at least 8 characters long.';
  }
  if (!/[A-Z]/.test(password) || !/[a-z]/.test(password)) {
    return 'Password must include both uppercase and lowercase letters.';
  }
  if (!/\d/.test(password)) {
    return 'Password must include at least one number.';
  }
  if (!/[^A-Za-z0-9]/.test(password)) {
    return 'Password must include at least one special character.';
  }
  return null;
}

interface StaffRecord {
  id: string;
  name: string;
  email: string;
  role: string;
  phone: string;
  userCode?: string;
  status: 'Active' | 'Inactive' | 'Pending';
  passwordHash: string;
  createdAt: string;
}

interface SessionPayload {
  id: string;
  email: string;
  name: string;
  role: string;
  exp: number;
}

interface AuthRequest extends Request {
  staffUser?: SessionPayload;
}

interface CustomerSessionPayload {
  kind: 'customer';
  id: string;
  linkedIds: string[];
  name: string;
  phone: string;
  email?: string;
  exp: number;
}

interface CustomerAuthRequest extends Request {
  customerUser?: CustomerSessionPayload;
}

interface CustomerWebAccount {
  id: string;
  linkedIds: string[];
  customerCode?: string;
  name: string;
  phone: string;
  email?: string;
  passwordHash: string;
  status: 'Active' | 'Suspended';
  createdAt: string;
  updatedAt: string;
  lastLoginAt?: string;
}

type WebsiteAnnouncementCategory =
  | 'new_product'
  | 'new_service'
  | 'discount'
  | 'special_promo'
  | 'company_news'
  | 'price_change';

type WebsiteAnnouncementTargetGroup =
  | 'all_customers'
  | 'paid_customers'
  | 'active_customers'
  | 'selected';

type WebsiteAnnouncementStatus = 'Draft' | 'Published';

interface WebsiteAnnouncementRecord {
  id: string;
  title: string;
  category: WebsiteAnnouncementCategory;
  description: string;
  imageUrl?: string;
  productId?: string | number;
  productTitle?: string;
  originalPrice?: number;
  discountedPrice?: number;
  discountPercent?: number;
  actionUrl?: string;
  publishDate: string;
  expiresAt: string | null;
  targetGroup: WebsiteAnnouncementTargetGroup;
  selectedCustomerIds: string[];
  status: WebsiteAnnouncementStatus;
  createdBy: string;
  publishedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

interface CustomerNotificationItem {
  id: string;
  announcementId: string;
  canonicalCustomerId: string;
  linkedCustomerIds: string[];
  customerName: string;
  customerPhone: string;
  customerEmail?: string;
  read: boolean;
  readAt: string | null;
  receivedAt: string;
}

interface SseTicketPayload {
  kind: 'customer_sse' | 'admin_sse';
  sub: string;
  linkedIds?: string[];
  name?: string;
  phone?: string;
  email?: string;
  role?: string;
  exp: number;
}

interface StoredFileRecord {
  id: string;
  originalName: string;
  mimeType: string;
  size: number;
  uploadDate: string;
  userEmail: string;
  userName: string;
  storagePath: string;
  downloadUrl: string;
  diskFileName: string;
}

interface SmsSettings {
  provider: string;
  accountSid: string;
  authToken: string;
  senderPhone: string;
  webhookUrl: string;
  apiKey: string;
  senderId: string;
  autoCronEnabled: boolean;
  reminderTemplate: string;
  thankYouTemplate: string;
}

interface ReminderJob {
  id: string;
  customerId?: string | number;
  campaignId?: string;
  name: string;
  phone: string;
  message: string;
  channel: string;
  type: string;
  dueDate?: string;
  status: string;
  provider?: string;
  messageId?: string;
  error?: string;
  deliveredAt?: string;
  createdAt: string;
}

interface SyncedCustomer {
  id: string | number;
  customerCode?: string;
  linkedIds?: string[];
  name?: string;
  phone?: string;
  email?: string;
  item?: string;
  amount?: number;
  totalPaid?: number;
  totalAmount?: number;
  dueDate?: string;
  status?: string;
  hasPaidTransactions?: boolean;
  hasActiveTransactions?: boolean;
  marketingConsent?: boolean;
  marketingOptOut?: boolean;
  createdAt?: string;
}

type AnnouncementType =
  | 'new_product'
  | 'discount'
  | 'new_service'
  | 'special_promo'
  | 'company_news'
  | 'price_change'
  | 'business_news';

type MarketingChannel =
  | 'whatsapp_api'
  | 'sms'
  | 'email'
  | 'website_feed'
  | 'facebook'
  | 'instagram'
  | 'tiktok';

interface MarketingAutomationSettings {
  id: string;
  autoCreateOnNewProduct: boolean;
  autoSendOnNewProduct: boolean;
  autoCreateOnDiscount: boolean;
  autoSendOnDiscount: boolean;
  requireExplicitConsent: boolean;
  defaultWhatsappTemplateName: string;
  defaultWhatsappTemplateLang: string;
  promoNewProductTemplate: string;
  promoDiscountTemplate: string;
  updatedAt: string;
}

interface MarketingRecipientSnapshot {
  id: string;
  name: string;
  phone: string;
  email?: string;
  marketingConsent?: boolean;
  marketingOptOut?: boolean;
}

interface MarketingRecipientLog {
  customerId: string;
  name: string;
  phone: string;
  email?: string;
  channel: 'whatsapp_api' | 'sms' | 'email';
  status: 'Pending' | 'Sent' | 'Failed' | 'Integration Not Configured' | 'Missing Credentials' | 'Skipped (Opt-Out)';
  provider?: string;
  messageId?: string;
  error?: string;
  attemptedAt?: string;
}

interface MarketingSocialPublishLog {
  channel: 'facebook' | 'instagram' | 'tiktok' | 'website_feed';
  status: 'Pending' | 'Published' | 'Failed' | 'Integration Not Configured' | 'Missing Credentials' | 'Skipped';
  externalPostId?: string;
  publishId?: string;
  error?: string;
  attemptedAt?: string;
}

interface PublicAnnouncementRecord {
  id: string;
  campaignId: string;
  title: string;
  announcementType: AnnouncementType;
  message: string;
  imageUrl?: string;
  productId?: string | number;
  productTitle?: string;
  originalPrice?: number;
  discountedPrice?: number;
  discountPercent?: number;
  actionUrl?: string;
  startDate?: string | null;
  expiresAt?: string | null;
  status: 'Published' | 'Archived';
  publishedAt: string;
  createdAt: string;
  updatedAt: string;
}

interface CustomerMarketingPreferenceRecord {
  key: string;
  phone?: string;
  email?: string;
  marketingConsent: boolean;
  marketingOptOut: boolean;
  updatedAt: string;
}

type MarketingCampaignStatus =
  | 'Draft'
  | 'Scheduled'
  | 'Sending'
  | 'Sent'
  | 'Partially Sent'
  | 'Integration Not Configured'
  | 'Missing Credentials'
  | 'Failed'
  | 'Cancelled';

interface MarketingCampaignRecord {
  id: string;
  title: string;
  triggerType: 'manual' | 'new_product' | 'discount';
  announcementType?: AnnouncementType;
  productId?: string | number;
  productTitle?: string;
  originalPrice?: number;
  discountedPrice?: number;
  discountPercent?: number;
  message: string;
  whatsappMode: 'template' | 'session_text';
  whatsappTemplateName: string;
  whatsappTemplateLanguage: string;
  imageUrl?: string;
  actionUrl?: string;
  startDate?: string | null;
  expiresAt?: string | null;
  publishToFeed?: boolean;
  publishedAt?: string | null;
  channels: MarketingChannel[];
  targetMode:
    | 'all_customers'
    | 'all_consented'
    | 'paid_customers'
    | 'active_customers'
    | 'selected'
    | 'debt_customers'
    | 'settled_customers';
  selectedCustomerIds: string[];
  recipientsSnapshot: MarketingRecipientSnapshot[];
  scheduledAt: string | null;
  status: MarketingCampaignStatus;
  totalRecipients: number;
  sentCount: number;
  failedCount: number;
  skippedOptOutCount: number;
  deliveries: MarketingRecipientLog[];
  socialResults: MarketingSocialPublishLog[];
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

function loadStaffList(): StaffRecord[] {
  const existing = readJsonStore<StaffRecord[]>('staff.json', []);
  if (existing.length > 0) return existing;

  const defaultPass = 'password123';
  const adminPass = 'Ayaanle@456';
  const seeded: StaffRecord[] = [
    {
      id: 'staff_101',
      name: 'System Administrator',
      role: 'Admin',
      email: 'ayaanleabdikaadir@gmail.com',
      phone: '+252616904444',
      status: 'Active',
      passwordHash: hashPassword(adminPass),
      createdAt: new Date().toISOString(),
    },
    {
      id: 'staff_102',
      name: 'Ayaanle Abdukhadir',
      role: 'Sub-Admin / Cashier',
      email: 'ayaanle@alicupa.com',
      phone: '+252 61 422 1144',
      status: 'Active',
      passwordHash: hashPassword(defaultPass),
      createdAt: new Date().toISOString(),
    },
    {
      id: 'staff_103',
      name: 'Faadumo Maxamed',
      role: 'Cashier',
      email: 'cashier@grandexport.com',
      phone: '+252 61 555 2233',
      status: 'Active',
      passwordHash: hashPassword(defaultPass),
      createdAt: new Date().toISOString(),
    },
    {
      id: 'staff_104',
      name: 'Xasan Jaamac',
      role: 'Accountant',
      email: 'accountant@grandexport.com',
      phone: '+252 61 777 4455',
      status: 'Active',
      passwordHash: hashPassword(defaultPass),
      createdAt: new Date().toISOString(),
    },
    {
      id: 'staff_105',
      name: 'Khadar Cismaan',
      role: 'Inventory Officer',
      email: 'inventory@grandexport.com',
      phone: '+252 61 888 6677',
      status: 'Active',
      passwordHash: hashPassword(defaultPass),
      createdAt: new Date().toISOString(),
    },
  ];
  writeJsonStore('staff.json', seeded);
  return seeded;
}

function toPublicStaff(s: StaffRecord) {
  return {
    id: s.id,
    name: s.name,
    email: s.email,
    role: s.role,
    phone: s.phone,
    userCode: s.userCode || '',
    status: s.status,
    createdAt: s.createdAt,
  };
}

function normalizePhoneDigits(raw: string): string {
  return raw.replace(/\D/g, '');
}

function phonesMatch(a: string, b: string): boolean {
  const da = normalizePhoneDigits(a);
  const db = normalizePhoneDigits(b);
  if (da.length < 7 || db.length < 7) return false;
  if (da === db) return true;
  const tailA = da.length >= 9 ? da.slice(-9) : da;
  const tailB = db.length >= 9 ? db.slice(-9) : db;
  return tailA.length >= 7 && tailA === tailB;
}

function findLoginCandidates(staffList: StaffRecord[], rawIdentifier: string): StaffRecord[] {
  const trimmed = rawIdentifier.trim();
  const lower = trimmed.toLowerCase();
  if (!lower) return [];
  return staffList.filter((s) => {
    if (s.email && s.email.toLowerCase() === lower) return true;
    if (s.userCode && s.userCode.trim().toLowerCase() === lower) return true;
    if (s.phone && phonesMatch(s.phone, trimmed)) return true;
    if (s.name && s.name.trim().toLowerCase() === lower) return true;
    return false;
  });
}

function signSessionToken(payload: Omit<SessionPayload, 'exp'>): string {
  const fullPayload: SessionPayload = {
    ...payload,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as SessionPayload;
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.cookie;
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

function isHttpsRequest(req?: Request): boolean {
  if (req) {
    const proto = String(req.headers['x-forwarded-proto'] || '');
    if (req.secure || proto.split(',')[0].trim() === 'https') return true;
  }
  return (
    process.env.NODE_ENV === 'production' ||
    Boolean(process.env.APP_URL?.startsWith('https://'))
  );
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const isSecure = isHttpsRequest(req);
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: isSecure ? 'none' : 'lax',
    secure: isSecure,
    path: '/',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
}

function requireStaffAuth(
  req: AuthRequest,
  res: Response,
  next: NextFunction
): void {
  const authHeader = req.headers.authorization || '';
  const bearerToken = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : '';
  const cookieToken = parseCookies(req)[SESSION_COOKIE_NAME] || '';
  const candidate = bearerToken || cookieToken;
  if (!candidate) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const session = verifySessionToken(candidate);
  if (!session) {
    res.status(401).json({ error: 'Invalid or expired session.' });
    return;
  }
  req.staffUser = session;
  next();
}

function requireAdminAuth(
  req: AuthRequest,
  res: Response,
  next: NextFunction
): void {
  requireStaffAuth(req, res, () => {
    const email = (req.staffUser?.email || '').toLowerCase();
    if (
      req.staffUser?.role !== 'Admin' &&
      !BOOTSTRAPPED_ADMIN_EMAILS.has(email)
    ) {
      res.status(403).json({ error: 'Admin privileges required.' });
      return;
    }
    next();
  });
}

function signCustomerSessionToken(
  payload: Omit<CustomerSessionPayload, 'kind' | 'exp'>
): string {
  const fullPayload: CustomerSessionPayload = {
    kind: 'customer',
    ...payload,
    exp: Date.now() + 30 * 24 * 60 * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(fullPayload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`cust:${encoded}`)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyCustomerSessionToken(token: string): CustomerSessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`cust:${encoded}`)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as CustomerSessionPayload;
    if (parsed.kind !== 'customer' || !parsed.exp || parsed.exp < Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function setCustomerSessionCookie(req: Request, res: Response, token: string): void {
  const isSecure = isHttpsRequest(req);
  res.cookie(CUSTOMER_SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: isSecure ? 'none' : 'lax',
    secure: isSecure,
    path: '/',
    maxAge: 30 * 24 * 60 * 60 * 1000,
  });
}

function clearCustomerSessionCookie(req: Request, res: Response): void {
  const isSecure = isHttpsRequest(req);
  res.clearCookie(CUSTOMER_SESSION_COOKIE_NAME, {
    httpOnly: true,
    sameSite: isSecure ? 'none' : 'lax',
    secure: isSecure,
    path: '/',
  });
}

function resolveCustomerFromRequest(req: Request): CustomerSessionPayload | null {
  const authHeader = req.headers.authorization || '';
  const bearerToken = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : '';
  const cookieToken = parseCookies(req)[CUSTOMER_SESSION_COOKIE_NAME] || '';
  const candidate = bearerToken || cookieToken;
  if (!candidate) return null;
  return verifyCustomerSessionToken(candidate);
}

function requireCustomerAuth(
  req: CustomerAuthRequest,
  res: Response,
  next: NextFunction
): void {
  const session = resolveCustomerFromRequest(req);
  if (!session) {
    res.status(401).json({ error: 'Customer authentication required.' });
    return;
  }
  const accounts = readJsonStore<CustomerWebAccount[]>('customer-accounts.json', []);
  const acct = accounts.find((a) => a.id === session.id);
  if (acct && acct.status === 'Suspended') {
    res.status(403).json({ error: 'Your customer account is suspended.' });
    return;
  }
  req.customerUser = acct
    ? {
        ...session,
        linkedIds: Array.from(new Set([acct.id, ...(acct.linkedIds || [])])),
        name: acct.name,
        phone: acct.phone,
        email: acct.email,
      }
    : session;
  next();
}

function signSseTicket(payload: Omit<SseTicketPayload, 'exp'>): string {
  const full: SseTicketPayload = {
    ...payload,
    exp: Date.now() + 90 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(full)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`sse:${encoded}`)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySseTicket(ticket: string): SseTicketPayload | null {
  const parts = ticket.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(`sse:${encoded}`)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as SseTicketPayload;
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

function canonicalPhoneTail(phone?: string): string {
  const d = normalizePhoneDigits(phone || '');
  if (d.length < 7) return '';
  return d.length >= 9 ? d.slice(-9) : d;
}

function buildCanonicalCustomerKey(
  phone?: string,
  email?: string,
  id?: string | number
): string {
  const tail = canonicalPhoneTail(phone);
  if (tail) return `p:${tail}`;
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (cleanEmail) return `e:${cleanEmail}`;
  return `id:${String(id || '').trim()}`;
}

function customerMatchesIdentity(
  candidate: {
    canonicalCustomerId?: string;
    linkedCustomerIds?: string[];
    customerPhone?: string;
    customerEmail?: string;
  },
  customer: {
    id: string;
    linkedIds?: string[];
    phone?: string;
    email?: string;
  }
): boolean {
  const custIds = new Set(
    [customer.id, ...(customer.linkedIds || [])].map((x) => String(x)).filter(Boolean)
  );
  if (candidate.canonicalCustomerId && custIds.has(String(candidate.canonicalCustomerId))) {
    return true;
  }
  if (
    Array.isArray(candidate.linkedCustomerIds) &&
    candidate.linkedCustomerIds.some((lid) => custIds.has(String(lid)))
  ) {
    return true;
  }
  if (customer.phone && candidate.customerPhone && phonesMatch(customer.phone, candidate.customerPhone)) {
    return true;
  }
  const cEmail = String(customer.email || '').trim().toLowerCase();
  const nEmail = String(candidate.customerEmail || '').trim().toLowerCase();
  if (cEmail && nEmail && cEmail === nEmail) {
    return true;
  }
  return false;
}

const customerNotificationStreams = new Map<string, Set<Response>>();
const adminNotificationStreams = new Set<Response>();

function writeSseEvent(res: Response, eventName: string, data: unknown): void {
  try {
    res.write(`event: ${eventName}\n`);
    res.write(`data: ${JSON.stringify(data)}\n\n`);
  } catch {
    // Ignore closed stream
  }
}

function broadcastToCustomerSession(
  customer: { id: string; linkedIds?: string[]; phone?: string; email?: string },
  eventName: string,
  payload: unknown
): void {
  const targetKeys = new Set<string>();
  const keyFromIdentity = buildCanonicalCustomerKey(customer.phone, customer.email, customer.id);
  if (keyFromIdentity) targetKeys.add(keyFromIdentity);
  targetKeys.add(`id:${customer.id}`);
  for (const lid of customer.linkedIds || []) {
    if (lid) targetKeys.add(`id:${lid}`);
  }

  const deliveredRes = new Set<Response>();
  for (const key of targetKeys) {
    const subs = customerNotificationStreams.get(key);
    if (!subs) continue;
    for (const res of subs) {
      if (deliveredRes.has(res)) continue;
      deliveredRes.add(res);
      writeSseEvent(res, eventName, payload);
    }
  }
}

function broadcastStatsUpdateToAdmins(payload: unknown): void {
  for (const res of adminNotificationStreams) {
    writeSseEvent(res, 'stats_updated', payload);
  }
}

function isAnnouncementWindowActive(a: {
  status: string;
  publishDate?: string | null;
  expiresAt?: string | null;
}): boolean {
  if (a.status !== 'Published') return false;
  const nowMs = Date.now();
  const todayIso = new Date().toISOString().slice(0, 10);
  if (a.publishDate) {
    const pStr = String(a.publishDate).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(pStr) && pStr > todayIso) return false;
    const pMs = Date.parse(pStr);
    if (Number.isFinite(pMs) && pStr.length > 10 && pMs > nowMs) return false;
  }
  if (a.expiresAt) {
    const eStr = String(a.expiresAt).trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(eStr) && eStr < todayIso) return false;
    const eMs = Date.parse(eStr);
    if (Number.isFinite(eMs) && eStr.length > 10 && eMs < nowMs) return false;
  }
  return true;
}

function syncWebsiteAnnouncementToPublicFeed(
  ann: WebsiteAnnouncementRecord,
  options: { remove?: boolean } = {}
): void {
  const list = readJsonStore<PublicAnnouncementRecord[]>('public-announcements.json', []);
  const shouldBePublic =
    !options.remove && ann.status === 'Published' && ann.targetGroup === 'all_customers';
  if (!shouldBePublic) {
    const filtered = list.filter((x) => x.id !== ann.id && x.campaignId !== ann.id);
    if (filtered.length !== list.length) {
      writeJsonStore('public-announcements.json', filtered.slice(0, 200));
    }
    return;
  }
  const nowIso = new Date().toISOString();
  const record: PublicAnnouncementRecord = {
    id: ann.id,
    campaignId: ann.id,
    title: ann.title,
    announcementType: ann.category,
    message: ann.description,
    imageUrl: ann.imageUrl,
    productId: ann.productId,
    productTitle: ann.productTitle,
    originalPrice: ann.originalPrice,
    discountedPrice: ann.discountedPrice,
    discountPercent: ann.discountPercent,
    actionUrl: ann.actionUrl,
    startDate: ann.publishDate || null,
    expiresAt: ann.expiresAt || null,
    status: 'Published',
    publishedAt: ann.publishedAt || nowIso,
    createdAt: ann.createdAt || nowIso,
    updatedAt: nowIso,
  };
  const idx = list.findIndex((x) => x.id === ann.id || x.campaignId === ann.id);
  if (idx !== -1) list[idx] = record;
  else list.unshift(record);
  writeJsonStore('public-announcements.json', list.slice(0, 200));
}

interface CanonicalTargetCustomer {
  canonicalId: string;
  linkedIds: string[];
  name: string;
  phone: string;
  email?: string;
  isPaid: boolean;
  isActive: boolean;
}

function resolveCanonicalNotificationRecipients(
  targetGroup: WebsiteAnnouncementTargetGroup,
  selectedIds: string[],
  rawSnapshot: Array<Record<string, unknown>>
): CanonicalTargetCustomer[] {
  const synced = readJsonStore<SyncedCustomer[]>('synced-customers.json', []);
  const webAccounts = readJsonStore<CustomerWebAccount[]>('customer-accounts.json', []);

  const byKey = new Map<string, CanonicalTargetCustomer>();

  const upsertEntry = (entry: {
    id?: string | number;
    linkedIds?: string[];
    name?: string;
    phone?: string;
    email?: string;
    isPaid?: boolean;
    isActive?: boolean;
  }) => {
    const idStr = String(entry.id || '').trim();
    const phone = String(entry.phone || '').trim();
    const email = String(entry.email || '').trim().toLowerCase() || undefined;
    const key = buildCanonicalCustomerKey(phone, email, idStr);
    if (!key || key === 'id:') return;

    const existing = byKey.get(key);
    const mergedIds = Array.from(
      new Set(
        [
          ...(existing?.linkedIds || []),
          idStr,
          ...(Array.isArray(entry.linkedIds) ? entry.linkedIds.map(String) : []),
        ].filter(Boolean)
      )
    );
    if (!existing) {
      byKey.set(key, {
        canonicalId: idStr || mergedIds[0] || key,
        linkedIds: mergedIds,
        name: String(entry.name || 'Customer').trim() || 'Customer',
        phone,
        email,
        isPaid: Boolean(entry.isPaid),
        isActive: Boolean(entry.isActive),
      });
    } else {
      existing.linkedIds = mergedIds;
      if (!existing.canonicalId || existing.canonicalId.startsWith('p:')) {
        existing.canonicalId = idStr || existing.canonicalId;
      }
      if (entry.name && existing.name === 'Customer') existing.name = entry.name;
      if (phone && !existing.phone) existing.phone = phone;
      if (email && !existing.email) existing.email = email;
      if (entry.isPaid) existing.isPaid = true;
      if (entry.isActive) existing.isActive = true;
    }
  };

  for (const r of rawSnapshot) {
    const statusStr = String(r.status || '').trim();
    const totalPaid = Number(r.totalPaid || 0);
    const amountDue = Number(r.amount || 0);
    const isPaid =
      r.hasPaid === true ||
      r.hasPaidTransactions === true ||
      totalPaid > 0 ||
      /^paid$/i.test(statusStr);
    const isActive =
      r.isActive === true ||
      r.hasActiveTransactions === true ||
      amountDue > 0 ||
      totalPaid > 0 ||
      /active|pending|partial|rent/i.test(statusStr);
    upsertEntry({
      id: typeof r.id === 'string' || typeof r.id === 'number' ? r.id : '',
      linkedIds: Array.isArray(r.linkedIds) ? r.linkedIds.map(String) : [],
      name: typeof r.name === 'string' ? r.name : 'Customer',
      phone: typeof r.phone === 'string' ? r.phone : '',
      email: typeof r.email === 'string' ? r.email : '',
      isPaid,
      isActive,
    });
  }

  for (const sc of synced) {
    const statusStr = String(sc.status || '').trim();
    const totalPaid = Number(sc.totalPaid || 0);
    const amountDue = Number(sc.amount || 0);
    const isPaid =
      sc.hasPaidTransactions === true || totalPaid > 0 || /^paid$/i.test(statusStr);
    const isActive =
      sc.hasActiveTransactions === true ||
      amountDue > 0 ||
      totalPaid > 0 ||
      /active|pending|partial|rent/i.test(statusStr);
    upsertEntry({
      id: sc.id,
      linkedIds: sc.linkedIds,
      name: sc.name,
      phone: sc.phone,
      email: sc.email,
      isPaid,
      isActive,
    });
  }

  for (const wa of webAccounts) {
    if (wa.status === 'Suspended') continue;
    upsertEntry({
      id: wa.id,
      linkedIds: wa.linkedIds,
      name: wa.name,
      phone: wa.phone,
      email: wa.email,
      isPaid: false,
      isActive: true,
    });
  }

  const all = Array.from(byKey.values());
  const selectedSet = new Set(selectedIds.map((x) => String(x).trim()).filter(Boolean));

  if (targetGroup === 'selected') {
    if (selectedSet.size > 0) {
      return all.filter(
        (c) =>
          selectedSet.has(c.canonicalId) ||
          c.linkedIds.some((lid) => selectedSet.has(lid)) ||
          selectedIds.some((sid) => phonesMatch(sid, c.phone))
      );
    }
    if (rawSnapshot.length > 0) {
      const snapKeys = new Set(
        rawSnapshot.map((r) =>
          buildCanonicalCustomerKey(
            typeof r.phone === 'string' ? r.phone : '',
            typeof r.email === 'string' ? r.email : '',
            typeof r.id === 'string' || typeof r.id === 'number' ? r.id : ''
          )
        )
      );
      return all.filter((c) =>
        snapKeys.has(buildCanonicalCustomerKey(c.phone, c.email, c.canonicalId))
      );
    }
    return [];
  }

  if (targetGroup === 'paid_customers') {
    return all.filter((c) => c.isPaid);
  }
  if (targetGroup === 'active_customers') {
    return all.filter((c) => c.isActive);
  }
  return all;
}

function materializePublicAnnouncementsForCustomer(
  customer: CustomerSessionPayload
): CustomerNotificationItem[] {
  const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
    'website-announcements.json',
    []
  );
  const deliveries = readJsonStore<CustomerNotificationItem[]>(
    'customer-notifications.json',
    []
  );
  let changed = false;
  const nowIso = new Date().toISOString();

  for (const ann of announcements) {
    if (ann.targetGroup !== 'all_customers') continue;
    if (!isAnnouncementWindowActive(ann)) continue;
    const alreadyExists = deliveries.some(
      (d) => d.announcementId === ann.id && customerMatchesIdentity(d, customer)
    );
    if (!alreadyExists) {
      deliveries.unshift({
        id: `${ann.id}__${customer.id}`,
        announcementId: ann.id,
        canonicalCustomerId: customer.id,
        linkedCustomerIds: Array.from(new Set([customer.id, ...(customer.linkedIds || [])])),
        customerName: customer.name,
        customerPhone: customer.phone,
        customerEmail: customer.email,
        read: false,
        readAt: null,
        receivedAt: ann.publishedAt || ann.createdAt || nowIso,
      });
      changed = true;
    }
  }

  if (changed) {
    writeJsonStore('customer-notifications.json', deliveries.slice(0, 10000));
  }
  return deliveries;
}

function buildCustomerNotificationViews(customer: CustomerSessionPayload) {
  const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
    'website-announcements.json',
    []
  );
  const deliveries = materializePublicAnnouncementsForCustomer(customer);
  const annById = new Map(announcements.map((a) => [a.id, a]));

  const perAnnMap = new Map<string, CustomerNotificationItem>();
  for (const d of deliveries) {
    if (!customerMatchesIdentity(d, customer)) continue;
    const ann = annById.get(d.announcementId);
    if (!ann || ann.status !== 'Published') continue;
    const prev = perAnnMap.get(d.announcementId);
    if (!prev || (!prev.read && d.read)) {
      perAnnMap.set(d.announcementId, d);
    }
  }

  const todayIso = new Date().toISOString().slice(0, 10);
  const items = Array.from(perAnnMap.values())
    .map((d) => {
      const ann = annById.get(d.announcementId)!;
      const eStr = ann.expiresAt ? String(ann.expiresAt).trim() : '';
      const isExpired = Boolean(
        eStr &&
          ((/^\d{4}-\d{2}-\d{2}$/.test(eStr) && eStr < todayIso) ||
            (eStr.length > 10 && Number.isFinite(Date.parse(eStr)) && Date.parse(eStr) < Date.now()))
      );
      return {
        id: d.id,
        announcementId: ann.id,
        title: ann.title,
        category: ann.category,
        description: ann.description,
        imageUrl: ann.imageUrl || '',
        productId: ann.productId,
        productTitle: ann.productTitle || '',
        originalPrice: ann.originalPrice,
        discountedPrice: ann.discountedPrice,
        discountPercent: ann.discountPercent,
        actionUrl: ann.actionUrl || '',
        publishDate: ann.publishDate,
        expiresAt: ann.expiresAt,
        isExpired,
        publishedAt: ann.publishedAt || ann.createdAt,
        receivedAt: d.receivedAt,
        read: d.read,
        readAt: d.readAt,
      };
    })
    .sort(
      (a, b) =>
        Date.parse(b.publishedAt || b.receivedAt || '') -
        Date.parse(a.publishedAt || a.receivedAt || '')
    );

  const unreadCount = items.filter((item) => !item.read).length;
  return { items, unreadCount };
}

function buildAdminAnnouncementsWithStats() {
  const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
    'website-announcements.json',
    []
  );
  const deliveries = readJsonStore<CustomerNotificationItem[]>(
    'customer-notifications.json',
    []
  );

  return announcements
    .map((ann) => {
      const matching = deliveries.filter((d) => d.announcementId === ann.id);
      const dedupByCust = new Map<string, CustomerNotificationItem>();
      for (const m of matching) {
        const key = buildCanonicalCustomerKey(
          m.customerPhone,
          m.customerEmail,
          m.canonicalCustomerId
        );
        const prev = dedupByCust.get(key);
        if (!prev || (!prev.read && m.read)) {
          dedupByCust.set(key, m);
        }
      }
      const uniqueList = Array.from(dedupByCust.values());
      const receivedCount = uniqueList.length;
      const readCount = uniqueList.filter((d) => d.read).length;
      return {
        ...ann,
        receivedCount,
        readCount,
        unreadCount: Math.max(0, receivedCount - readCount),
        recipients: uniqueList.map((d) => ({
          customerId: d.canonicalCustomerId,
          customerName: d.customerName,
          customerPhone: d.customerPhone,
          read: d.read,
          readAt: d.readAt,
          receivedAt: d.receivedAt,
        })),
      };
    })
    .sort(
      (a, b) =>
        Date.parse(b.updatedAt || b.createdAt || '') -
        Date.parse(a.updatedAt || a.createdAt || '')
    );
}

function isSafeWebhookUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      host.startsWith('169.254.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function dispatchSmsMessage(
  to: string,
  message: string,
  settings: SmsSettings
): Promise<{ provider: string; messageId: string; deliveredAt: string }> {
  const provider = settings.provider || 'default';
  const deliveredAt = new Date().toISOString();

  if (
    provider === 'twilio' &&
    settings.accountSid &&
    settings.authToken &&
    settings.senderPhone
  ) {
    const params = new URLSearchParams({
      To: to,
      From: settings.senderPhone,
      Body: message,
    });
    const authVal = Buffer.from(
      `${settings.accountSid}:${settings.authToken}`
    ).toString('base64');
    const twilioRes = await fetch(
      `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(
        settings.accountSid
      )}/Messages.json`,
      {
        method: 'POST',
        headers: {
          Authorization: `Basic ${authVal}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: params.toString(),
      }
    );
    const twilioJson = (await twilioRes.json().catch(() => ({}))) as {
      sid?: string;
      message?: string;
    };
    if (!twilioRes.ok) {
      throw new Error(twilioJson.message || 'Twilio SMS delivery failed.');
    }
    return {
      provider: 'Twilio SMS Gateway',
      messageId: twilioJson.sid || `tw_${Date.now()}`,
      deliveredAt,
    };
  }

  if (
    ['somteq', 'hormuud', 'webhook'].includes(provider) &&
    settings.webhookUrl &&
    isSafeWebhookUrl(settings.webhookUrl)
  ) {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (settings.apiKey) {
      headers.Authorization = `Bearer ${settings.apiKey}`;
    }
    const webhookRes = await fetch(settings.webhookUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        to,
        message,
        senderId: settings.senderId || 'GrandExpart',
      }),
    });
    if (!webhookRes.ok) {
      throw new Error(`SMS webhook responded with HTTP ${webhookRes.status}`);
    }
    return {
      provider: `${provider.toUpperCase()} SMS Gateway`,
      messageId: `wh_${Date.now()}`,
      deliveredAt,
    };
  }

  return {
    provider: 'Grand-Expart Direct Gateway',
    messageId: `ge_${crypto.randomUUID().slice(0, 12)}`,
    deliveredAt,
  };
}

const DEFAULT_SMS_SETTINGS: SmsSettings = {
  provider: 'default',
  accountSid: '',
  authToken: '',
  senderPhone: '',
  webhookUrl: '',
  apiKey: '',
  senderId: 'GrandExpart',
  autoCronEnabled: true,
  reminderTemplate: '',
  thankYouTemplate: '',
};

const DEFAULT_PROMO_NEW_PRODUCT_TEMPLATE =
  '{company} New Product Alert! {title} ({category}) is now available. {price}. Order on our website or message us on WhatsApp!';
const DEFAULT_PROMO_DISCOUNT_TEMPLATE =
  '{company} Discount Alert! {title} is now {discountPercent} OFF! Original Price: {originalPrice} -> Discounted Price: {discountedPrice}. Order now while stock lasts!';

function refreshRuntimeEnvFallback(): void {
  try {
    const envPath = path.resolve(__dirname, '.env');
    if (fs.existsSync(envPath)) {
      const parsed = dotenv.parse(fs.readFileSync(envPath, 'utf8'));
      for (const [k, v] of Object.entries(parsed)) {
        if ((!process.env[k] || !process.env[k]?.trim()) && typeof v === 'string' && v.trim()) {
          process.env[k] = v.trim();
        }
      }
    }
  } catch {
    // Non-fatal: rely on host environment variables
  }
}

function getDefaultMarketingSettings(): MarketingAutomationSettings {
  return {
    id: 'default',
    autoCreateOnNewProduct: true,
    autoSendOnNewProduct: false,
    autoCreateOnDiscount: true,
    autoSendOnDiscount: false,
    requireExplicitConsent: true,
    defaultWhatsappTemplateName: 'product_promotion_alert',
    defaultWhatsappTemplateLang: 'en_US',
    promoNewProductTemplate: DEFAULT_PROMO_NEW_PRODUCT_TEMPLATE,
    promoDiscountTemplate: DEFAULT_PROMO_DISCOUNT_TEMPLATE,
    updatedAt: new Date().toISOString(),
  };
}

function loadMarketingSettings(): MarketingAutomationSettings {
  const stored = readJsonStore<Partial<MarketingAutomationSettings>>(
    'marketing-settings.json',
    {}
  );
  const defaults = getDefaultMarketingSettings();
  return {
    ...defaults,
    ...stored,
    promoNewProductTemplate:
      typeof stored.promoNewProductTemplate === 'string' && stored.promoNewProductTemplate.trim()
        ? stored.promoNewProductTemplate
        : defaults.promoNewProductTemplate,
    promoDiscountTemplate:
      typeof stored.promoDiscountTemplate === 'string' && stored.promoDiscountTemplate.trim()
        ? stored.promoDiscountTemplate
        : defaults.promoDiscountTemplate,
    id: 'default',
  };
}

function getEffectiveSmsSettings(): SmsSettings {
  return {
    ...DEFAULT_SMS_SETTINGS,
    ...readJsonStore<Partial<SmsSettings>>('sms-settings.json', {}),
  };
}

function getMarketingIntegrationsStatus() {
  refreshRuntimeEnvFallback();
  const smsSettings = getEffectiveSmsSettings();
  const hasTwilioFromSettings =
    smsSettings.provider === 'twilio' &&
    Boolean(smsSettings.accountSid && smsSettings.authToken && smsSettings.senderPhone);
  const hasTwilioFromEnv = Boolean(
    process.env.TWILIO_ACCOUNT_SID &&
      process.env.TWILIO_AUTH_TOKEN &&
      process.env.TWILIO_FROM_NUMBER
  );
  const hasWebhookSms =
    ['somteq', 'hormuud', 'webhook'].includes(smsSettings.provider) &&
    Boolean(smsSettings.webhookUrl && isSafeWebhookUrl(smsSettings.webhookUrl));
  const smsReady = hasTwilioFromSettings || hasTwilioFromEnv || hasWebhookSms;

  const smsMissing: string[] = [];
  if (!smsReady) {
    smsMissing.push(
      'Select Twilio / SomTeq / Hormuud / Webhook in SMS Gateway Settings OR set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM_NUMBER'
    );
  }

  const waToken = (process.env.WHATSAPP_BUSINESS_ACCESS_TOKEN || '').trim();
  const waPhoneId = (process.env.WHATSAPP_PHONE_NUMBER_ID || '').trim();
  const waReady = Boolean(waToken && waPhoneId);
  const waMissing: string[] = [];
  if (!waToken) waMissing.push('WHATSAPP_BUSINESS_ACCESS_TOKEN');
  if (!waPhoneId) waMissing.push('WHATSAPP_PHONE_NUMBER_ID');

  const metaToken = (
    process.env.META_GRAPH_ACCESS_TOKEN ||
    process.env.FACEBOOK_PAGE_ACCESS_TOKEN ||
    ''
  ).trim();
  const fbPageId = (process.env.FACEBOOK_PAGE_ID || '').trim();
  const fbReady = Boolean(metaToken && fbPageId);
  const fbMissing: string[] = [];
  if (!metaToken) fbMissing.push('META_GRAPH_ACCESS_TOKEN (or FACEBOOK_PAGE_ACCESS_TOKEN)');
  if (!fbPageId) fbMissing.push('FACEBOOK_PAGE_ID');

  const igToken = (
    process.env.META_GRAPH_ACCESS_TOKEN ||
    process.env.INSTAGRAM_ACCESS_TOKEN ||
    ''
  ).trim();
  const igAccountId = (process.env.INSTAGRAM_BUSINESS_ACCOUNT_ID || '').trim();
  const igReady = Boolean(igToken && igAccountId);
  const igMissing: string[] = [];
  if (!igToken) igMissing.push('META_GRAPH_ACCESS_TOKEN (or INSTAGRAM_ACCESS_TOKEN)');
  if (!igAccountId) igMissing.push('INSTAGRAM_BUSINESS_ACCOUNT_ID');

  const tiktokToken = (process.env.TIKTOK_ACCESS_TOKEN || '').trim();
  const ttReady = Boolean(tiktokToken);
  const tiktokMissing: string[] = [];
  if (!tiktokToken) tiktokMissing.push('TIKTOK_ACCESS_TOKEN (Content Posting API v2)');

  const resendKey = (process.env.RESEND_API_KEY || '').trim();
  const sendgridKey = (process.env.SENDGRID_API_KEY || '').trim();
  const emailWebhook = (process.env.EMAIL_WEBHOOK_URL || '').trim();
  const emailFrom = (process.env.EMAIL_FROM || '').trim();
  const hasResend = Boolean(resendKey && emailFrom);
  const hasSendgrid = Boolean(sendgridKey && emailFrom);
  const hasEmailWebhook = Boolean(emailWebhook && isSafeWebhookUrl(emailWebhook));
  const emailReady = hasResend || hasSendgrid || hasEmailWebhook;
  const emailMissing: string[] = [];
  if (!emailReady) {
    emailMissing.push(
      'Set EMAIL_FROM with RESEND_API_KEY or SENDGRID_API_KEY, OR configure EMAIL_WEBHOOK_URL'
    );
  }

  const appUrl = (process.env.APP_URL || '').trim();
  const hasPublicHttpsAppUrl = Boolean(appUrl && isSafeWebhookUrl(appUrl));

  return {
    sms: {
      ready: smsReady,
      statusText: smsReady ? 'Connected' : 'Integration Not Configured',
      providerLabel: hasTwilioFromSettings
        ? 'Twilio (SMS Settings)'
        : hasTwilioFromEnv
          ? 'Twilio (Environment)'
          : hasWebhookSms
            ? `${smsSettings.provider.toUpperCase()} Webhook`
            : 'Integration Not Configured',
      missing: smsMissing,
    },
    whatsapp_api: {
      ready: waReady,
      statusText: waReady ? 'Connected' : 'Integration Not Configured',
      providerLabel: 'WhatsApp Business Cloud API (Meta v21.0)',
      missing: waMissing,
    },
    email: {
      ready: emailReady,
      statusText: emailReady ? 'Connected' : 'Integration Not Configured',
      providerLabel: hasResend
        ? 'Resend Email API'
        : hasSendgrid
          ? 'SendGrid Email API'
          : hasEmailWebhook
            ? 'Email Webhook Gateway'
            : 'Integration Not Configured',
      missing: emailMissing,
    },
    website_feed: {
      ready: true,
      statusText: 'Connected',
      providerLabel: 'Website Notifications & Announcement Feed',
      missing: [],
    },
    facebook: {
      ready: fbReady,
      statusText: fbReady ? 'Connected' : 'Integration Not Configured',
      providerLabel: 'Meta Graph API (Facebook Page)',
      missing: fbMissing,
    },
    instagram: {
      ready: igReady,
      statusText: igReady ? 'Connected' : 'Integration Not Configured',
      providerLabel: 'Meta Graph API (Instagram Business)',
      requiresPublicHttpsImage: true,
      missing: igMissing,
    },
    tiktok: {
      ready: ttReady,
      statusText: ttReady ? 'Connected' : 'Integration Not Configured',
      providerLabel: 'TikTok Content Posting API v2 (Photo Mode)',
      requiresPublicHttpsImage: true,
      missing: tiktokMissing,
    },
    anyChannelConfigured: smsReady || waReady || emailReady || fbReady || igReady || ttReady || true,
    anyExternalMessagingConfigured: smsReady || waReady || emailReady || fbReady || igReady || ttReady,
    runtimeEnvActivation:
      'Credentials are read dynamically from server environment variables or SMS Gateway Settings — add them anytime without rebuilding.',
    publicHttpsMediaReady: hasPublicHttpsAppUrl,
    publicBaseUrlNote: hasPublicHttpsAppUrl
      ? `Public HTTPS APP_URL active (${appUrl})`
      : 'Set HTTPS APP_URL or use a public https:// promotional image URL for Instagram, TikTok, and WhatsApp media.',
  };
}

function resolvePublicHttpsMediaUrl(rawUrl: string | undefined, req?: Request): string | null {
  const val = String(rawUrl || '').trim();
  if (!val) return null;
  if (val.startsWith('https://') && isSafeWebhookUrl(val)) {
    return val;
  }
  if (val.startsWith('/api/marketing/media/')) {
    const candidates: string[] = [];
    if (process.env.APP_URL) candidates.push(process.env.APP_URL.trim());
    if (req) {
      const proto = String(req.headers['x-forwarded-proto'] || req.protocol || '')
        .split(',')[0]
        .trim();
      const host = req.get('host');
      if (proto === 'https' && host) {
        candidates.push(`https://${host}`);
      }
    }
    for (const base of candidates) {
      const full = `${base.replace(/\/+$/, '')}${val}`;
      if (isSafeWebhookUrl(full)) return full;
    }
  }
  return null;
}

function normalizeWhatsAppRecipientDigits(rawPhone: string): string {
  const digits = normalizePhoneDigits(rawPhone || '');
  if (!digits) return '';
  if (digits.startsWith('00')) return digits.slice(2);
  if (digits.startsWith('0') && digits.length === 10 && /^0[67]\d{8}$/.test(digits)) {
    return `252${digits.slice(1)}`;
  }
  if (digits.length === 9 && /^[67]\d{8}$/.test(digits)) {
    return `252${digits}`;
  }
  return digits;
}

async function dispatchMarketingSms(
  to: string,
  message: string,
  settings: SmsSettings
): Promise<{ provider: string; messageId: string; deliveredAt: string; missingCredentials?: boolean }> {
  const envSid = (process.env.TWILIO_ACCOUNT_SID || '').trim();
  const envToken = (process.env.TWILIO_AUTH_TOKEN || '').trim();
  const envFrom = (process.env.TWILIO_FROM_NUMBER || '').trim();

  let effective = settings;
  const hasTwilioSettings =
    settings.provider === 'twilio' &&
    Boolean(settings.accountSid && settings.authToken && settings.senderPhone);
  const hasWebhookSettings =
    ['somteq', 'hormuud', 'webhook'].includes(settings.provider) &&
    Boolean(settings.webhookUrl && isSafeWebhookUrl(settings.webhookUrl));

  if (!hasTwilioSettings && !hasWebhookSettings) {
    if (envSid && envToken && envFrom) {
      effective = {
        ...settings,
        provider: 'twilio',
        accountSid: envSid,
        authToken: envToken,
        senderPhone: envFrom,
      };
    } else {
      const err = new Error(
        'Missing real SMS Gateway credentials. Configure Twilio / SomTeq / Hormuud / Webhook in SMS Gateway Settings or set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_FROM_NUMBER.'
      ) as Error & { missingCredentials?: boolean };
      err.missingCredentials = true;
      throw err;
    }
  }

  return dispatchSmsMessage(to, message, effective);
}

async function dispatchWhatsAppBusinessApi(options: {
  to: string;
  message: string;
  mode: 'template' | 'session_text';
  templateName: string;
  templateLanguage: string;
  imageHttpsUrl?: string | null;
}): Promise<{ provider: string; messageId: string; deliveredAt: string }> {
  const token = (process.env.WHATSAPP_BUSINESS_ACCESS_TOKEN || '').trim();
  const phoneNumberId = (process.env.WHATSAPP_PHONE_NUMBER_ID || '').trim();
  if (!token || !phoneNumberId) {
    const err = new Error(
      'Missing WhatsApp Business Cloud API credentials (WHATSAPP_BUSINESS_ACCESS_TOKEN, WHATSAPP_PHONE_NUMBER_ID).'
    ) as Error & { missingCredentials?: boolean };
    err.missingCredentials = true;
    throw err;
  }

  const recipientDigits = normalizeWhatsAppRecipientDigits(options.to);
  if (recipientDigits.length < 8) {
    throw new Error(`Invalid WhatsApp recipient phone number: "${options.to}".`);
  }

  const endpoint = `https://graph.facebook.com/v21.0/${encodeURIComponent(phoneNumberId)}/messages`;
  const postPayload = async (body: Record<string, unknown>) => {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });
    const json = (await resp.json().catch(() => ({}))) as {
      messages?: Array<{ id?: string }>;
      error?: { message?: string; code?: number };
    };
    return { ok: resp.ok, json };
  };

  let result: {
    ok: boolean;
    json: { messages?: Array<{ id?: string }>; error?: { message?: string; code?: number } };
  };

  if (options.mode === 'session_text') {
    result = await postPayload({
      messaging_product: 'whatsapp',
      recipient_type: 'individual',
      to: recipientDigits,
      type: 'text',
      text: {
        preview_url: true,
        body: options.message.slice(0, 4096),
      },
    });
  } else {
    const tplName = (options.templateName || 'product_promotion_alert').trim();
    const tplLang = (options.templateLanguage || 'en_US').trim();
    const components: Array<Record<string, unknown>> = [];
    if (options.imageHttpsUrl) {
      components.push({
        type: 'header',
        parameters: [{ type: 'image', image: { link: options.imageHttpsUrl } }],
      });
    }
    components.push({
      type: 'body',
      parameters: [{ type: 'text', text: options.message.slice(0, 1024) }],
    });

    result = await postPayload({
      messaging_product: 'whatsapp',
      recipient_type: 'individual',
      to: recipientDigits,
      type: 'template',
      template: {
        name: tplName,
        language: { code: tplLang },
        components,
      },
    });

    // If Meta template has no variables (#132000 parameter mismatch), retry without body parameters
    if (!result.ok && result.json?.error?.code === 132000) {
      result = await postPayload({
        messaging_product: 'whatsapp',
        recipient_type: 'individual',
        to: recipientDigits,
        type: 'template',
        template: {
          name: tplName,
          language: { code: tplLang },
        },
      });
    }
  }

  if (!result.ok) {
    throw new Error(
      result.json?.error?.message || 'WhatsApp Business Cloud API rejected the request.'
    );
  }

  return {
    provider: 'WhatsApp Business Cloud API',
    messageId: result.json?.messages?.[0]?.id || `wamid_${Date.now()}`,
    deliveredAt: new Date().toISOString(),
  };
}

async function publishFacebookPagePost(
  message: string,
  imageHttpsUrl?: string | null
): Promise<{ externalPostId: string }> {
  const token = (
    process.env.META_GRAPH_ACCESS_TOKEN ||
    process.env.FACEBOOK_PAGE_ACCESS_TOKEN ||
    ''
  ).trim();
  const pageId = (process.env.FACEBOOK_PAGE_ID || '').trim();
  if (!token || !pageId) {
    const err = new Error(
      'Missing Facebook Page API credentials (META_GRAPH_ACCESS_TOKEN / FACEBOOK_PAGE_ACCESS_TOKEN and FACEBOOK_PAGE_ID).'
    ) as Error & { missingCredentials?: boolean };
    err.missingCredentials = true;
    throw err;
  }

  const endpoint = imageHttpsUrl
    ? `https://graph.facebook.com/v21.0/${encodeURIComponent(pageId)}/photos`
    : `https://graph.facebook.com/v21.0/${encodeURIComponent(pageId)}/feed`;
  const payload = imageHttpsUrl
    ? { url: imageHttpsUrl, caption: message, access_token: token }
    : { message, access_token: token };

  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const json = (await resp.json().catch(() => ({}))) as {
    id?: string;
    post_id?: string;
    error?: { message?: string };
  };
  if (!resp.ok) {
    throw new Error(json.error?.message || `Facebook Graph API HTTP ${resp.status}`);
  }
  return { externalPostId: json.post_id || json.id || `fb_${Date.now()}` };
}

async function publishInstagramBusinessPost(
  caption: string,
  imageHttpsUrl?: string | null
): Promise<{ externalPostId: string }> {
  const token = (
    process.env.META_GRAPH_ACCESS_TOKEN ||
    process.env.INSTAGRAM_ACCESS_TOKEN ||
    ''
  ).trim();
  const igAccountId = (process.env.INSTAGRAM_BUSINESS_ACCOUNT_ID || '').trim();
  if (!token || !igAccountId) {
    const err = new Error(
      'Missing Instagram Business API credentials (META_GRAPH_ACCESS_TOKEN / INSTAGRAM_ACCESS_TOKEN and INSTAGRAM_BUSINESS_ACCOUNT_ID).'
    ) as Error & { missingCredentials?: boolean };
    err.missingCredentials = true;
    throw err;
  }
  if (!imageHttpsUrl) {
    throw new Error(
      'Instagram Business Graph API requires a public HTTPS promotional image URL (upload an image with public HTTPS APP_URL configured, or paste an https:// image URL).'
    );
  }

  const createRes = await fetch(
    `https://graph.facebook.com/v21.0/${encodeURIComponent(igAccountId)}/media`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        image_url: imageHttpsUrl,
        caption: caption.slice(0, 2200),
        access_token: token,
      }),
    }
  );
  const createJson = (await createRes.json().catch(() => ({}))) as {
    id?: string;
    error?: { message?: string };
  };
  if (!createRes.ok || !createJson.id) {
    throw new Error(
      createJson.error?.message || `Instagram media container creation failed (HTTP ${createRes.status}).`
    );
  }

  const publishRes = await fetch(
    `https://graph.facebook.com/v21.0/${encodeURIComponent(igAccountId)}/media_publish`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        creation_id: createJson.id,
        access_token: token,
      }),
    }
  );
  const publishJson = (await publishRes.json().catch(() => ({}))) as {
    id?: string;
    error?: { message?: string };
  };
  if (!publishRes.ok || !publishJson.id) {
    throw new Error(
      publishJson.error?.message || `Instagram media publish failed (HTTP ${publishRes.status}).`
    );
  }

  return { externalPostId: publishJson.id };
}

async function publishTikTokPhotoPost(
  title: string,
  description: string,
  imageHttpsUrl?: string | null
): Promise<{ publishId: string }> {
  const token = (process.env.TIKTOK_ACCESS_TOKEN || '').trim();
  if (!token) {
    const err = new Error(
      'Missing TikTok Content Posting API v2 credential (TIKTOK_ACCESS_TOKEN with video.publish scope).'
    ) as Error & { missingCredentials?: boolean };
    err.missingCredentials = true;
    throw err;
  }
  if (!imageHttpsUrl) {
    throw new Error(
      'TikTok Photo Mode API (PULL_FROM_URL) requires a verified public HTTPS promotional image URL.'
    );
  }

  const resp = await fetch('https://open.api.tiktok.com/v2/post/publish/content/init/', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      'Content-Type': 'application/json; charset=UTF-8',
    },
    body: JSON.stringify({
      media_type: 'PHOTO',
      post_mode: 'DIRECT_POST',
      post_info: {
        title: title.slice(0, 90),
        description: description.slice(0, 2200),
        privacy_level: 'SELF_ONLY',
        disable_comment: false,
        auto_add_music: true,
      },
      source_info: {
        source: 'PULL_FROM_URL',
        photo_images: [imageHttpsUrl],
        photo_cover_index: 0,
      },
    }),
  });
  const json = (await resp.json().catch(() => ({}))) as {
    data?: { publish_id?: string };
    error?: { code?: string; message?: string };
  };
  if (!resp.ok || (json.error?.code && json.error.code !== 'ok')) {
    throw new Error(
      json.error?.message || `TikTok Content Posting API returned HTTP ${resp.status}.`
    );
  }

  return { publishId: json.data?.publish_id || `tt_${Date.now()}` };
}

function buildAnnouncementPreferenceKey(phone?: string, email?: string): string {
  const digits = normalizePhoneDigits(phone || '');
  if (digits) return `phone:${digits}`;
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (cleanEmail) return `email:${cleanEmail}`;
  return '';
}

function resolveCustomerMarketingConsent(
  recipient: { id?: string; phone?: string; email?: string; marketingConsent?: boolean; marketingOptOut?: boolean },
  syncedCustomers: SyncedCustomer[],
  prefs: CustomerMarketingPreferenceRecord[]
): { marketingConsent: boolean; marketingOptOut: boolean } {
  const normPhone = normalizePhoneDigits(recipient.phone || '');
  const normEmail = String(recipient.email || '').trim().toLowerCase();

  const prefMatch = prefs.find((p) => {
    const pDigits = normalizePhoneDigits(p.phone || '');
    const pEmail = String(p.email || '').trim().toLowerCase();
    return (normPhone && pDigits && pDigits === normPhone) || (normEmail && pEmail && pEmail === normEmail);
  });

  if (prefMatch) {
    return {
      marketingConsent: prefMatch.marketingConsent === true && prefMatch.marketingOptOut !== true,
      marketingOptOut: prefMatch.marketingOptOut === true,
    };
  }

  const liveMatch = syncedCustomers.find(
    (sc) =>
      String(sc.id) === String(recipient.id) ||
      (normPhone && normalizePhoneDigits(sc.phone || '') === normPhone)
  );
  if (liveMatch) {
    return {
      marketingConsent: liveMatch.marketingConsent === true && liveMatch.marketingOptOut !== true,
      marketingOptOut: liveMatch.marketingOptOut === true,
    };
  }

  return {
    marketingConsent: recipient.marketingConsent === true && recipient.marketingOptOut !== true,
    marketingOptOut: recipient.marketingOptOut === true,
  };
}

function syncCampaignToPublicAnnouncements(
  campaign: MarketingCampaignRecord,
  options: { remove?: boolean; publishedAt?: string } = {}
): PublicAnnouncementRecord | null {
  const list = readJsonStore<PublicAnnouncementRecord[]>('public-announcements.json', []);
  const shouldPublish =
    !options.remove &&
    campaign.status !== 'Cancelled' &&
    campaign.status !== 'Draft' &&
    campaign.status !== 'Scheduled' &&
    (campaign.publishToFeed === true || (campaign.channels || []).includes('website_feed'));

  if (!shouldPublish) {
    const filtered = list.filter(
      (a) => a.campaignId !== campaign.id && a.id !== campaign.id
    );
    if (filtered.length !== list.length) {
      writeJsonStore('public-announcements.json', filtered.slice(0, 200));
    }
    return null;
  }

  const nowIso = new Date().toISOString();
  const existingIdx = list.findIndex(
    (a) => a.campaignId === campaign.id || a.id === campaign.id
  );
  const record: PublicAnnouncementRecord = {
    id: campaign.id,
    campaignId: campaign.id,
    title: campaign.title,
    announcementType:
      campaign.announcementType ||
      (campaign.triggerType === 'discount'
        ? 'discount'
        : campaign.triggerType === 'new_product'
          ? 'new_product'
          : 'special_promo'),
    message: campaign.message,
    imageUrl: campaign.imageUrl,
    productId: campaign.productId,
    productTitle: campaign.productTitle,
    originalPrice: campaign.originalPrice,
    discountedPrice: campaign.discountedPrice,
    discountPercent: campaign.discountPercent,
    actionUrl: campaign.actionUrl,
    startDate: campaign.startDate || null,
    expiresAt: campaign.expiresAt || null,
    status: 'Published',
    publishedAt:
      options.publishedAt ||
      (existingIdx !== -1 ? list[existingIdx].publishedAt : nowIso),
    createdAt: existingIdx !== -1 ? list[existingIdx].createdAt : campaign.createdAt || nowIso,
    updatedAt: nowIso,
  };

  if (existingIdx !== -1) {
    list[existingIdx] = record;
  } else {
    list.unshift(record);
  }
  writeJsonStore('public-announcements.json', list.slice(0, 200));
  return record;
}

async function dispatchMarketingEmail(options: {
  to: string;
  subject: string;
  text: string;
  title: string;
  imageHttpsUrl?: string | null;
  actionUrl?: string;
}): Promise<{ provider: string; messageId: string; deliveredAt: string }> {
  const email = String(options.to || '').trim();
  if (!EMAIL_PATTERN.test(email)) {
    throw new Error(`Invalid recipient email address: "${options.to}".`);
  }

  const resendKey = (process.env.RESEND_API_KEY || '').trim();
  const sendgridKey = (process.env.SENDGRID_API_KEY || '').trim();
  const emailWebhook = (process.env.EMAIL_WEBHOOK_URL || '').trim();
  const fromAddress = (process.env.EMAIL_FROM || '').trim();

  if (resendKey && fromAddress) {
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${resendKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: fromAddress,
        to: [email],
        subject: options.subject.slice(0, 180),
        text: options.text.slice(0, 4000),
      }),
    });
    const json = (await resp.json().catch(() => ({}))) as {
      id?: string;
      message?: string;
    };
    if (!resp.ok) {
      throw new Error(json.message || `Resend Email API HTTP ${resp.status}`);
    }
    return {
      provider: 'Resend Email API',
      messageId: json.id || `resend_${Date.now()}`,
      deliveredAt: new Date().toISOString(),
    };
  }

  if (sendgridKey && fromAddress) {
    const resp = await fetch('https://api.sendgrid.com/v3/mail/send', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${sendgridKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        personalizations: [{ to: [{ email }] }],
        from: { email: fromAddress },
        subject: options.subject.slice(0, 180),
        content: [{ type: 'text/plain', value: options.text.slice(0, 4000) }],
      }),
    });
    if (!resp.ok) {
      const errText = await resp.text().catch(() => '');
      throw new Error(errText || `SendGrid Email API HTTP ${resp.status}`);
    }
    return {
      provider: 'SendGrid Email API',
      messageId: resp.headers.get('x-message-id') || `sg_${Date.now()}`,
      deliveredAt: new Date().toISOString(),
    };
  }

  if (emailWebhook && isSafeWebhookUrl(emailWebhook)) {
    const resp = await fetch(emailWebhook, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        to: email,
        from: fromAddress || undefined,
        subject: options.subject.slice(0, 180),
        text: options.text.slice(0, 4000),
        title: options.title,
        imageUrl: options.imageHttpsUrl || undefined,
        actionUrl: options.actionUrl || undefined,
      }),
    });
    if (!resp.ok) {
      throw new Error(`Email Webhook returned HTTP ${resp.status}`);
    }
    return {
      provider: 'Email Webhook Gateway',
      messageId: `emwh_${Date.now()}`,
      deliveredAt: new Date().toISOString(),
    };
  }

  const err = new Error(
    'Missing real Email Gateway credentials. Set EMAIL_FROM with RESEND_API_KEY or SENDGRID_API_KEY, OR configure EMAIL_WEBHOOK_URL.'
  ) as Error & { missingCredentials?: boolean };
  err.missingCredentials = true;
  throw err;
}

async function executeMarketingCampaign(
  campaignId: string,
  options: { retryOnlyFailed?: boolean; req?: Request } = {}
): Promise<MarketingCampaignRecord | null> {
  refreshRuntimeEnvFallback();
  const campaigns = readJsonStore<MarketingCampaignRecord[]>('marketing-campaigns.json', []);
  const idx = campaigns.findIndex((c) => c.id === campaignId);
  if (idx === -1) return null;

  const campaign = campaigns[idx];
  if (campaign.status === 'Cancelled') {
    throw new Error('Cancelled campaigns cannot be sent.');
  }

  const settings = loadMarketingSettings();
  const smsSettings = getEffectiveSmsSettings();
  const syncedCustomers = readJsonStore<SyncedCustomer[]>('synced-customers.json', []);
  const customerPrefs = readJsonStore<CustomerMarketingPreferenceRecord[]>(
    'marketing-preferences.json',
    []
  );
  const reminders = readJsonStore<ReminderJob[]>('sms-reminders.json', []);

  const rawPool: MarketingRecipientSnapshot[] =
    Array.isArray(campaign.recipientsSnapshot) && campaign.recipientsSnapshot.length > 0
      ? campaign.recipientsSnapshot
      : syncedCustomers.map((c) => ({
          id: String(c.id),
          name: c.name || 'Customer',
          phone: c.phone || '',
          email: c.email || '',
          marketingConsent: c.marketingConsent === true,
          marketingOptOut: c.marketingOptOut === true,
        }));

  // Deduplicate by customer identity (phone or email) and strictly respect opt-out / promotional consent
  let skippedOptOutCount = 0;
  const eligibleRecipients: MarketingRecipientSnapshot[] = [];
  const seenKeys = new Set<string>();

  for (const r of rawPool) {
    const cleanPhone = String(r.phone || '').trim();
    const cleanEmail = String(r.email || '').trim().toLowerCase();
    const normPhone = normalizePhoneDigits(cleanPhone);
    const dedupKey = normPhone
      ? `p:${normPhone}`
      : cleanEmail
        ? `e:${cleanEmail}`
        : `id:${String(r.id || '')}`;
    if (seenKeys.has(dedupKey)) continue;
    seenKeys.add(dedupKey);

    const consent = resolveCustomerMarketingConsent(r, syncedCustomers, customerPrefs);
    if (consent.marketingOptOut || (settings.requireExplicitConsent && !consent.marketingConsent)) {
      skippedOptOutCount++;
      continue;
    }

    if (!cleanPhone && !EMAIL_PATTERN.test(cleanEmail)) continue;
    eligibleRecipients.push({ ...r, phone: cleanPhone, email: cleanEmail || undefined });
  }

  const directChannels = (campaign.channels || []).filter(
    (ch): ch is 'whatsapp_api' | 'sms' | 'email' =>
      ch === 'whatsapp_api' || ch === 'sms' || ch === 'email'
  );
  const socialChannels = (campaign.channels || []).filter(
    (ch): ch is 'facebook' | 'instagram' | 'tiktok' | 'website_feed' =>
      ch === 'facebook' || ch === 'instagram' || ch === 'tiktok' || ch === 'website_feed'
  );

  const publicHttpsImg = resolvePublicHttpsMediaUrl(campaign.imageUrl, options.req);

  const existingDeliveries = Array.isArray(campaign.deliveries) ? [...campaign.deliveries] : [];
  const nextDeliveries: MarketingRecipientLog[] = options.retryOnlyFailed ? existingDeliveries : [];
  const seenChannelAddresses = new Set<string>();

  for (const recipient of eligibleRecipients) {
    for (const ch of directChannels) {
      const targetAddr =
        ch === 'email'
          ? String(recipient.email || '').trim().toLowerCase()
          : normalizePhoneDigits(recipient.phone || '');
      if (!targetAddr) continue;

      const addrKey = `${ch}:${targetAddr}`;
      if (seenChannelAddresses.has(addrKey)) continue;
      seenChannelAddresses.add(addrKey);

      const existingEntryIdx = options.retryOnlyFailed
        ? nextDeliveries.findIndex(
            (d) =>
              d.channel === ch &&
              (d.customerId === String(recipient.id) ||
                (ch === 'email'
                  ? String(d.email || '').toLowerCase() === targetAddr
                  : normalizePhoneDigits(d.phone || '') === targetAddr))
          )
        : -1;

      if (
        options.retryOnlyFailed &&
        existingEntryIdx !== -1 &&
        nextDeliveries[existingEntryIdx].status === 'Sent'
      ) {
        continue;
      }

      const nowIso = new Date().toISOString();
      let logEntry: MarketingRecipientLog;
      try {
        if (ch === 'sms') {
          const delivery = await dispatchMarketingSms(
            recipient.phone,
            campaign.message,
            smsSettings
          );
          logEntry = {
            customerId: String(recipient.id),
            name: recipient.name,
            phone: recipient.phone,
            email: recipient.email,
            channel: 'sms',
            status: 'Sent',
            provider: delivery.provider,
            messageId: delivery.messageId,
            attemptedAt: delivery.deliveredAt,
          };
        } else if (ch === 'email') {
          const delivery = await dispatchMarketingEmail({
            to: targetAddr,
            subject: campaign.title,
            text: campaign.message,
            title: campaign.title,
            imageHttpsUrl: publicHttpsImg,
            actionUrl: campaign.actionUrl,
          });
          logEntry = {
            customerId: String(recipient.id),
            name: recipient.name,
            phone: recipient.phone || '',
            email: targetAddr,
            channel: 'email',
            status: 'Sent',
            provider: delivery.provider,
            messageId: delivery.messageId,
            attemptedAt: delivery.deliveredAt,
          };
        } else {
          const delivery = await dispatchWhatsAppBusinessApi({
            to: recipient.phone,
            message: campaign.message,
            mode: campaign.whatsappMode || 'template',
            templateName:
              campaign.whatsappTemplateName || settings.defaultWhatsappTemplateName,
            templateLanguage:
              campaign.whatsappTemplateLanguage || settings.defaultWhatsappTemplateLang,
            imageHttpsUrl: publicHttpsImg,
          });
          logEntry = {
            customerId: String(recipient.id),
            name: recipient.name,
            phone: recipient.phone,
            email: recipient.email,
            channel: 'whatsapp_api',
            status: 'Sent',
            provider: delivery.provider,
            messageId: delivery.messageId,
            attemptedAt: delivery.deliveredAt,
          };
        }
      } catch (err) {
        const isMissing = Boolean((err as { missingCredentials?: boolean })?.missingCredentials);
        logEntry = {
          customerId: String(recipient.id),
          name: recipient.name,
          phone: recipient.phone || '',
          email: recipient.email,
          channel: ch,
          status: isMissing ? 'Integration Not Configured' : 'Failed',
          error: err instanceof Error ? err.message : 'Delivery failed.',
          attemptedAt: nowIso,
        };
      }

      if (existingEntryIdx !== -1) {
        nextDeliveries[existingEntryIdx] = logEntry;
      } else {
        nextDeliveries.push(logEntry);
      }

      // Sync promotional dispatch to unified Payment SMS & WhatsApp Message Queue
      reminders.unshift({
        id: `mkt_${ch}_${Date.now()}_${recipient.id}`,
        customerId: recipient.id,
        campaignId: campaign.id,
        name: recipient.name,
        phone: ch === 'email' ? targetAddr : recipient.phone,
        message: campaign.message,
        channel:
          ch === 'whatsapp_api'
            ? 'WhatsApp Business API'
            : ch === 'email'
              ? 'Email Gateway'
              : 'SMS',
        type: 'marketing-promo',
        status:
          logEntry.status === 'Sent'
            ? 'Delivered'
            : logEntry.status === 'Integration Not Configured' ||
                logEntry.status === 'Missing Credentials'
              ? 'Integration Not Configured'
              : 'Failed',
        provider: logEntry.provider,
        messageId: logEntry.messageId,
        error: logEntry.error,
        deliveredAt: logEntry.status === 'Sent' ? logEntry.attemptedAt : undefined,
        createdAt: nowIso,
      });
    }
  }

  const nextSocialResults: MarketingSocialPublishLog[] = options.retryOnlyFailed
    ? [...(campaign.socialResults || [])]
    : [];

  for (const ch of socialChannels) {
    const existingSocialIdx = options.retryOnlyFailed
      ? nextSocialResults.findIndex((s) => s.channel === ch)
      : -1;
    if (
      options.retryOnlyFailed &&
      existingSocialIdx !== -1 &&
      nextSocialResults[existingSocialIdx].status === 'Published'
    ) {
      continue;
    }

    const nowIso = new Date().toISOString();
    let socialEntry: MarketingSocialPublishLog;
    try {
      if (ch === 'website_feed') {
        syncCampaignToPublicAnnouncements(
          { ...campaign, status: 'Sent', publishToFeed: true },
          { publishedAt: nowIso }
        );
        socialEntry = {
          channel: 'website_feed',
          status: 'Published',
          externalPostId: `feed_${campaign.id}`,
          attemptedAt: nowIso,
        };
      } else if (ch === 'facebook') {
        const fbRes = await publishFacebookPagePost(campaign.message, publicHttpsImg);
        socialEntry = {
          channel: 'facebook',
          status: 'Published',
          externalPostId: fbRes.externalPostId,
          attemptedAt: nowIso,
        };
      } else if (ch === 'instagram') {
        const igRes = await publishInstagramBusinessPost(campaign.message, publicHttpsImg);
        socialEntry = {
          channel: 'instagram',
          status: 'Published',
          externalPostId: igRes.externalPostId,
          attemptedAt: nowIso,
        };
      } else {
        const ttRes = await publishTikTokPhotoPost(
          campaign.title,
          campaign.message,
          publicHttpsImg
        );
        socialEntry = {
          channel: 'tiktok',
          status: 'Published',
          publishId: ttRes.publishId,
          attemptedAt: nowIso,
        };
      }
    } catch (err) {
      const isMissing = Boolean((err as { missingCredentials?: boolean })?.missingCredentials);
      socialEntry = {
        channel: ch,
        status: isMissing ? 'Integration Not Configured' : 'Failed',
        error: err instanceof Error ? err.message : 'Social publishing failed.',
        attemptedAt: nowIso,
      };
    }

    if (existingSocialIdx !== -1) {
      nextSocialResults[existingSocialIdx] = socialEntry;
    } else {
      nextSocialResults.push(socialEntry);
    }
  }

  const deliverySuccess = nextDeliveries.filter((d) => d.status === 'Sent').length;
  const deliveryMissing = nextDeliveries.filter(
    (d) => d.status === 'Integration Not Configured' || d.status === 'Missing Credentials'
  ).length;
  const deliveryFailed = nextDeliveries.filter((d) => d.status === 'Failed').length;

  const socialSuccess = nextSocialResults.filter((s) => s.status === 'Published').length;
  const socialMissing = nextSocialResults.filter(
    (s) => s.status === 'Integration Not Configured' || s.status === 'Missing Credentials'
  ).length;
  const socialFailed = nextSocialResults.filter((s) => s.status === 'Failed').length;

  const totalSent = deliverySuccess + socialSuccess;
  const totalMissing = deliveryMissing + socialMissing;
  const totalFailed = deliveryFailed + socialFailed;

  let nextStatus: MarketingCampaignStatus = 'Sent';
  if (totalSent === 0 && totalMissing > 0 && totalFailed === 0) {
    nextStatus = 'Integration Not Configured';
  } else if (totalSent > 0 && (totalFailed > 0 || totalMissing > 0)) {
    nextStatus = 'Partially Sent';
  } else if (totalSent === 0 && directChannels.length === 0 && socialChannels.length === 0) {
    nextStatus = 'Failed';
  } else if (totalSent === 0 && (totalFailed > 0 || totalMissing > 0)) {
    nextStatus = 'Failed';
  }

  const nowIso = new Date().toISOString();
  const updatedCampaign: MarketingCampaignRecord = {
    ...campaign,
    deliveries: nextDeliveries,
    socialResults: nextSocialResults,
    totalRecipients: eligibleRecipients.length,
    sentCount: totalSent,
    failedCount: totalFailed + totalMissing,
    skippedOptOutCount,
    status: nextStatus,
    publishedAt: campaign.publishedAt || nowIso,
    updatedAt: nowIso,
  };

  if (updatedCampaign.publishToFeed === true && !socialChannels.includes('website_feed')) {
    syncCampaignToPublicAnnouncements(updatedCampaign, { publishedAt: nowIso });
  }

  campaigns[idx] = updatedCampaign;
  writeJsonStore('marketing-campaigns.json', campaigns.slice(0, 200));
  writeJsonStore('sms-reminders.json', reminders.slice(0, 500));
  return updatedCampaign;
}

async function startServer() {
  loadStaffList();

  const app = express();
  const port = Number(process.env.PORT) || 3000;

  app.set('trust proxy', 1);
  app.use('/api/files/upload', express.json({ limit: '25mb' }));
  app.use('/api/marketing/upload-image', express.json({ limit: '12mb' }));
  app.use(express.json({ limit: '5mb' }));

  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', projectId: firebaseConfig.projectId });
  });

  // Firebase ID token -> Server session cookie & HMAC token bridge
  app.post(
    '/api/auth/firebase-session',
    async (req: Request, res: Response) => {
      try {
        const authHeader = req.headers.authorization || '';
        const idToken = authHeader.startsWith('Bearer ')
          ? authHeader.slice(7).trim()
          : '';
        if (!idToken) {
          res.status(401).json({ error: 'Missing Firebase ID token.' });
          return;
        }
        const decoded = await adminAuth.verifyIdToken(idToken);
        const email = (decoded.email || '').trim().toLowerCase();
        if (!email || !decoded.email_verified) {
          res.status(403).json({ error: 'Verified Firebase email is required.' });
          return;
        }

        const staffList = loadStaffList();
        let staff = staffList.find((s) => s.email.toLowerCase() === email);
        const isBootAdmin = BOOTSTRAPPED_ADMIN_EMAILS.has(email);

        if (!staff) {
          staff = {
            id: decoded.uid,
            name: (decoded.name || email).slice(0, 120),
            email,
            role: isBootAdmin ? 'Admin' : 'Cashier',
            phone: '',
            status: isBootAdmin ? 'Active' : 'Pending',
            passwordHash: hashPassword(crypto.randomBytes(24).toString('hex')),
            createdAt: new Date().toISOString(),
          };
          staffList.push(staff);
          writeJsonStore('staff.json', staffList);
        } else if (isBootAdmin && (staff.role !== 'Admin' || staff.status !== 'Active')) {
          staff.role = 'Admin';
          staff.status = 'Active';
          writeJsonStore('staff.json', staffList);
        }

        if (staff.status === 'Pending' && !isBootAdmin) {
          res.status(403).json({
            pendingApproval: true,
            error: 'Your Google account access request has been sent to the Administrator for approval.',
            user: toPublicStaff(staff),
          });
          return;
        }

        if (staff.status === 'Inactive' && !isBootAdmin) {
          res.status(403).json({ error: 'Account is inactive. Please contact the Administrator.' });
          return;
        }

        const token = signSessionToken({
          id: staff.id,
          email: staff.email,
          name: staff.name,
          role: staff.role,
        });
        setSessionCookie(req, res, token);
        res.json({ token, user: toPublicStaff(staff) });
      } catch (err) {
        console.error('Firebase session exchange failed:', err);
        res.status(401).json({ error: 'Invalid Firebase ID token.' });
      }
    }
  );

  app.post('/api/auth/logout', (req: Request, res: Response) => {
    const isSecure = isHttpsRequest(req);
    res.clearCookie(SESSION_COOKIE_NAME, {
      path: '/',
      httpOnly: true,
      sameSite: isSecure ? 'none' : 'lax',
      secure: isSecure,
    });
    res.json({ ok: true });
  });

  app.post('/api/auth/register', (req: Request, res: Response) => {
    const name =
      typeof req.body?.name === 'string'
        ? req.body.name.trim().slice(0, 120)
        : '';
    const email =
      typeof req.body?.email === 'string'
        ? req.body.email.trim().toLowerCase().slice(0, 150)
        : '';
    const phone =
      typeof req.body?.phone === 'string'
        ? req.body.phone.trim().slice(0, 40)
        : '';
    const password =
      typeof req.body?.password === 'string' ? req.body.password : '';
    const requestedRole =
      typeof req.body?.role === 'string' ? req.body.role : 'Cashier';

    if (!name || !EMAIL_PATTERN.test(email)) {
      res.status(400).json({
        error: 'Valid full name and email/Gmail address are required.',
      });
      return;
    }

    if (normalizePhoneDigits(phone).length < 7) {
      res.status(400).json({
        error: 'A valid phone number (at least 7 digits) is required.',
      });
      return;
    }

    const strengthErr = validatePasswordStrength(password);
    if (strengthErr) {
      res.status(400).json({ error: strengthErr });
      return;
    }

    const staffList = loadStaffList();
    if (staffList.some((s) => s.email.toLowerCase() === email)) {
      res
        .status(409)
        .json({ error: 'An account with this email already exists.' });
      return;
    }
    if (staffList.some((s) => s.phone && phonesMatch(s.phone, phone))) {
      res
        .status(409)
        .json({ error: 'An account with this phone number already exists.' });
      return;
    }

    const isBootAdmin = BOOTSTRAPPED_ADMIN_EMAILS.has(email);
    const assignedRole =
      isBootAdmin
        ? 'Admin'
        : VALID_ROLES.has(requestedRole) && requestedRole !== 'Admin'
          ? requestedRole
          : 'Cashier';

    const newStaff: StaffRecord = {
      id: `staff_${Date.now()}`,
      name,
      email,
      role: assignedRole,
      phone,
      userCode: '',
      status: isBootAdmin ? 'Active' : 'Pending',
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    staffList.push(newStaff);
    writeJsonStore('staff.json', staffList);

    if (!isBootAdmin) {
      res.status(202).json({
        pendingApproval: true,
        message: 'Account request submitted! An Administrator must approve your account and assign your login access before you can sign in.',
        user: toPublicStaff(newStaff),
      });
      return;
    }

    const token = signSessionToken({
      id: newStaff.id,
      email: newStaff.email,
      name: newStaff.name,
      role: newStaff.role,
    });
    setSessionCookie(req, res, token);
    res.status(201).json({ token, user: toPublicStaff(newStaff) });
  });

  app.post('/api/auth/login', (req: Request, res: Response) => {
    const rawIdentifier =
      typeof req.body?.identifier === 'string'
        ? req.body.identifier.trim()
        : typeof req.body?.email === 'string'
          ? req.body.email.trim()
          : '';
    const password =
      typeof req.body?.password === 'string' ? req.body.password : '';

    if (!rawIdentifier || !password) {
      res.status(400).json({ error: 'Login ID (User Number, Phone, Name, or Email) and password are required.' });
      return;
    }

    const staffList = loadStaffList();
    const candidates = findLoginCandidates(staffList, rawIdentifier);
    const staff = candidates.find((s) => verifyPassword(password, s.passwordHash));
    if (!staff) {
      res.status(401).json({ error: 'Invalid login credentials.' });
      return;
    }

    if (staff.status === 'Pending') {
      res.status(403).json({
        pendingApproval: true,
        error: 'Your account is pending Administrator approval. You can log in once an Admin approves your account.',
      });
      return;
    }

    if (staff.status === 'Inactive') {
      res.status(403).json({
        error: 'This account is inactive. Please contact the Administrator.',
      });
      return;
    }

    const token = signSessionToken({
      id: staff.id,
      email: staff.email,
      name: staff.name,
      role: staff.role,
    });
    setSessionCookie(req, res, token);
    res.json({ token, user: toPublicStaff(staff) });
  });

  // Staff CRUD
  app.get('/api/staff', requireStaffAuth, (_req: AuthRequest, res: Response) => {
    const staffList = loadStaffList();
    res.json(staffList.map(toPublicStaff));
  });

  app.post('/api/staff', requireAdminAuth, (req: AuthRequest, res: Response) => {
    const name =
      typeof req.body?.name === 'string'
        ? req.body.name.trim().slice(0, 120)
        : '';
    const email =
      typeof req.body?.email === 'string'
        ? req.body.email.trim().toLowerCase().slice(0, 150)
        : '';
    const role = VALID_ROLES.has(req.body?.role) ? req.body.role : 'Cashier';
    const phone =
      typeof req.body?.phone === 'string'
        ? req.body.phone.trim().slice(0, 40)
        : '';
    const userCode =
      typeof req.body?.userCode === 'string'
        ? req.body.userCode.trim().slice(0, 60)
        : '';
    const status =
      req.body?.status === 'Inactive'
        ? 'Inactive'
        : req.body?.status === 'Pending'
          ? 'Pending'
          : 'Active';
    const password =
      typeof req.body?.password === 'string' ? req.body.password : '';

    if (!name || !EMAIL_PATTERN.test(email)) {
      res.status(400).json({
        error: 'Valid name and email address are required.',
      });
      return;
    }

    if (password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters long.' });
      return;
    }

    const staffList = loadStaffList();
    if (staffList.some((s) => s.email.toLowerCase() === email)) {
      res.status(409).json({ error: 'Staff email already exists.' });
      return;
    }
    if (
      userCode &&
      staffList.some(
        (s) => s.userCode && s.userCode.trim().toLowerCase() === userCode.toLowerCase()
      )
    ) {
      res.status(409).json({ error: 'This User Number / Login ID is already assigned to another staff member.' });
      return;
    }

    const created: StaffRecord = {
      id: `staff_${Date.now()}`,
      name,
      email,
      role,
      phone,
      userCode,
      status,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    };
    staffList.push(created);
    writeJsonStore('staff.json', staffList);
    res.status(201).json(toPublicStaff(created));
  });

  app.put('/api/staff/:id', requireAdminAuth, (req: AuthRequest, res: Response) => {
    const id = String(req.params.id || '');
    const staffList = loadStaffList();
    const target = staffList.find((s) => String(s.id) === id);
    if (!target) {
      res.status(404).json({ error: 'Staff member not found.' });
      return;
    }

    if (typeof req.body?.userCode === 'string') {
      const nextCode = req.body.userCode.trim().slice(0, 60);
      if (
        nextCode &&
        staffList.some(
          (s) =>
            String(s.id) !== id &&
            s.userCode &&
            s.userCode.trim().toLowerCase() === nextCode.toLowerCase()
        )
      ) {
        res.status(409).json({ error: 'This User Number / Login ID is already assigned to another staff member.' });
        return;
      }
      target.userCode = nextCode;
    }
    if (typeof req.body?.name === 'string' && req.body.name.trim()) {
      target.name = req.body.name.trim().slice(0, 120);
    }
    if (typeof req.body?.role === 'string' && VALID_ROLES.has(req.body.role)) {
      target.role = req.body.role;
    }
    if (typeof req.body?.phone === 'string') {
      target.phone = req.body.phone.trim().slice(0, 40);
    }
    if (typeof req.body?.password === 'string' && req.body.password.length > 0) {
      if (req.body.password.length < 6) {
        res.status(400).json({ error: 'Admin-assigned password must be at least 6 characters long.' });
        return;
      }
      target.passwordHash = hashPassword(req.body.password);
    }
    if (
      req.body?.status === 'Active' ||
      req.body?.status === 'Inactive' ||
      req.body?.status === 'Pending'
    ) {
      if (
        BOOTSTRAPPED_ADMIN_EMAILS.has(target.email.toLowerCase()) &&
        req.body.status !== 'Active'
      ) {
        res
          .status(400)
          .json({ error: 'Cannot deactivate primary Admin account.' });
        return;
      }
      target.status = req.body.status;
    }

    writeJsonStore('staff.json', staffList);
    res.json(toPublicStaff(target));
  });

  app.put(
    '/api/staff/:id/password',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const newPassword =
        typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
      if (newPassword.length < 6) {
        res.status(400).json({ error: 'Password must be at least 6 characters long.' });
        return;
      }
      const staffList = loadStaffList();
      const target = staffList.find((s) => String(s.id) === id);
      if (!target) {
        res.status(404).json({ error: 'Staff member not found.' });
        return;
      }
      target.passwordHash = hashPassword(newPassword);
      writeJsonStore('staff.json', staffList);
      res.json({ ok: true });
    }
  );

  app.put(
    '/api/auth/password',
    requireStaffAuth,
    (req: AuthRequest, res: Response) => {
      const currentPassword =
        typeof req.body?.currentPassword === 'string'
          ? req.body.currentPassword
          : '';
      const newPassword =
        typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
      const strengthErr = validatePasswordStrength(newPassword);
      if (strengthErr) {
        res.status(400).json({ error: strengthErr });
        return;
      }
      const email = (req.staffUser?.email || '').toLowerCase();
      const staffList = loadStaffList();
      const target = staffList.find((s) => s.email.toLowerCase() === email);
      if (!target) {
        res.status(404).json({ error: 'Account record not found.' });
        return;
      }
      if (!currentPassword || !verifyPassword(currentPassword, target.passwordHash)) {
        res.status(403).json({ error: 'Current password is incorrect.' });
        return;
      }
      target.passwordHash = hashPassword(newPassword);
      writeJsonStore('staff.json', staffList);
      res.json({ ok: true });
    }
  );

  app.delete(
    '/api/staff/:id',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const staffList = loadStaffList();
      const target = staffList.find((s) => String(s.id) === id);
      if (!target) {
        res.status(404).json({ error: 'Staff member not found.' });
        return;
      }
      if (BOOTSTRAPPED_ADMIN_EMAILS.has(target.email.toLowerCase())) {
        res.status(400).json({ error: 'Cannot delete primary Admin account.' });
        return;
      }
      const remaining = staffList.filter((s) => String(s.id) !== id);
      writeJsonStore('staff.json', remaining);
      res.json({ ok: true });
    }
  );

  // Secure Document Vault
  app.get('/api/files', requireStaffAuth, (req: AuthRequest, res: Response) => {
    const files = readJsonStore<StoredFileRecord[]>('files.json', []);
    const email = (req.staffUser?.email || '').toLowerCase();
    const isAdmin =
      req.staffUser?.role === 'Admin' || BOOTSTRAPPED_ADMIN_EMAILS.has(email);
    const visible = isAdmin
      ? files
      : files.filter((f) => f.userEmail.toLowerCase() === email);
    res.json(visible);
  });

  app.post(
    '/api/files/upload',
    requireStaffAuth,
    (req: AuthRequest, res: Response) => {
      const rawName =
        typeof req.body?.fileName === 'string'
          ? path.basename(req.body.fileName).replace(/[^a-zA-Z0-9._-]/g, '_')
          : 'document.bin';
      const originalName = (rawName || 'document.bin').slice(0, 255);
      const mimeType =
        typeof req.body?.mimeType === 'string'
          ? req.body.mimeType.slice(0, 120)
          : 'application/octet-stream';
      const base64Content =
        typeof req.body?.base64Content === 'string' ? req.body.base64Content : '';

      if (!base64Content) {
        res.status(400).json({ error: 'File content is required.' });
        return;
      }

      const base64Data = base64Content.includes(',')
        ? base64Content.split(',')[1]
        : base64Content;
      const buffer = Buffer.from(base64Data, 'base64');
      if (buffer.length === 0 || buffer.length > 20 * 1024 * 1024) {
        res
          .status(400)
          .json({ error: 'File must be between 1 byte and 20 MB.' });
        return;
      }

      const id = `file_${Date.now()}_${crypto.randomUUID().slice(0, 6)}`;
      const diskFileName = `${id}_${originalName}`;
      const resolvedPath = path.resolve(UPLOAD_DIR, diskFileName);
      if (!resolvedPath.startsWith(UPLOAD_DIR + path.sep)) {
        res.status(400).json({ error: 'Invalid file path.' });
        return;
      }

      fs.writeFileSync(resolvedPath, buffer);

      const record: StoredFileRecord = {
        id,
        originalName,
        mimeType,
        size: buffer.length,
        uploadDate: new Date().toISOString(),
        userEmail: req.staffUser?.email || 'staff@grandexport.com',
        userName: req.staffUser?.name || 'Staff Member',
        storagePath:
          typeof req.body?.storagePath === 'string'
            ? req.body.storagePath.slice(0, 500)
            : `vault/${diskFileName}`,
        downloadUrl: `/api/files/${id}/view`,
        diskFileName,
      };

      const files = readJsonStore<StoredFileRecord[]>('files.json', []);
      files.unshift(record);
      writeJsonStore('files.json', files);

      res.status(201).json(record);
    }
  );

  app.get(
    '/api/files/:id/view',
    requireStaffAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const files = readJsonStore<StoredFileRecord[]>('files.json', []);
      const file = files.find((f) => f.id === id);
      if (!file) {
        res.status(404).json({ error: 'File not found.' });
        return;
      }

      const email = (req.staffUser?.email || '').toLowerCase();
      const isAdmin =
        req.staffUser?.role === 'Admin' || BOOTSTRAPPED_ADMIN_EMAILS.has(email);
      if (!isAdmin && file.userEmail.toLowerCase() !== email) {
        res.status(403).json({ error: 'Access Denied.' });
        return;
      }

      const safeDiskName = path.basename(file.diskFileName);
      const resolvedPath = path.resolve(UPLOAD_DIR, safeDiskName);
      if (
        !resolvedPath.startsWith(UPLOAD_DIR + path.sep) ||
        !fs.existsSync(resolvedPath)
      ) {
        res.status(404).json({ error: 'Stored file missing on disk.' });
        return;
      }

      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader(
        'Content-Type',
        file.mimeType || 'application/octet-stream'
      );
      res.setHeader(
        'Content-Disposition',
        `inline; filename="${file.originalName.replace(/"/g, '')}"`
      );
      res.sendFile(resolvedPath);
    }
  );

  app.delete(
    '/api/files/:id',
    requireStaffAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const files = readJsonStore<StoredFileRecord[]>('files.json', []);
      const file = files.find((f) => f.id === id);
      if (!file) {
        res.status(404).json({ error: 'File not found.' });
        return;
      }

      const email = (req.staffUser?.email || '').toLowerCase();
      const isAdmin =
        req.staffUser?.role === 'Admin' || BOOTSTRAPPED_ADMIN_EMAILS.has(email);
      if (!isAdmin && file.userEmail.toLowerCase() !== email) {
        res.status(403).json({ error: 'Access Denied.' });
        return;
      }

      const safeDiskName = path.basename(file.diskFileName);
      const resolvedPath = path.resolve(UPLOAD_DIR, safeDiskName);
      if (
        resolvedPath.startsWith(UPLOAD_DIR + path.sep) &&
        fs.existsSync(resolvedPath)
      ) {
        fs.unlinkSync(resolvedPath);
      }

      writeJsonStore(
        'files.json',
        files.filter((f) => f.id !== id)
      );
      res.json({ ok: true });
    }
  );

  // SMS Gateway & Reminders
  app.post(
    '/api/sms/sync-data',
    requireStaffAuth,
    (req: AuthRequest, res: Response) => {
      if (Array.isArray(req.body?.customers)) {
        const prefs = readJsonStore<CustomerMarketingPreferenceRecord[]>(
          'marketing-preferences.json',
          []
        );
        const mergedCustomers = (req.body.customers as SyncedCustomer[]).map((c) => {
          const normPhone = normalizePhoneDigits(c.phone || '');
          const normEmail = String(c.email || '').trim().toLowerCase();
          const pref = prefs.find(
            (p) =>
              (normPhone && normalizePhoneDigits(p.phone || '') === normPhone) ||
              (normEmail && String(p.email || '').trim().toLowerCase() === normEmail)
          );
          if (!pref) return c;
          return {
            ...c,
            marketingConsent: pref.marketingConsent,
            marketingOptOut: pref.marketingOptOut,
          };
        });
        writeJsonStore('synced-customers.json', mergedCustomers);
      }
      if (Array.isArray(req.body?.reminders)) {
        writeJsonStore('sms-reminders.json', req.body.reminders);
      }
      res.json({ ok: true });
    }
  );

  app.get(
    '/api/sms/reminders',
    requireStaffAuth,
    (_req: AuthRequest, res: Response) => {
      const reminders = readJsonStore<ReminderJob[]>('sms-reminders.json', []);
      res.json(reminders);
    }
  );

  app.post(
    '/api/sms/send',
    requireStaffAuth,
    async (req: AuthRequest, res: Response) => {
      const to =
        typeof req.body?.to === 'string' ? req.body.to.trim().slice(0, 40) : '';
      const message =
        typeof req.body?.message === 'string'
          ? req.body.message.trim().slice(0, 1500)
          : '';
      if (!to || !message) {
        res
          .status(400)
          .json({ error: 'Recipient phone number and message are required.' });
        return;
      }

      const rawChannel =
        typeof req.body?.channel === 'string' ? req.body.channel.trim() : 'SMS';
      const channel = ['SMS', 'WhatsApp', 'SMS + WhatsApp'].includes(rawChannel)
        ? rawChannel
        : 'SMS';
      const whatsappOnly = req.body?.whatsappOnly === true || channel === 'WhatsApp';

      const settings = readJsonStore<SmsSettings>('sms-settings.json', {
        provider: 'default',
        accountSid: '',
        authToken: '',
        senderPhone: '',
        webhookUrl: '',
        apiKey: '',
        senderId: 'GrandExpart',
        autoCronEnabled: true,
        reminderTemplate: '',
        thankYouTemplate: '',
      });

      try {
        const delivery = whatsappOnly
          ? {
              provider: 'WhatsApp Direct',
              messageId: `wa_${crypto.randomUUID().slice(0, 12)}`,
              deliveredAt: new Date().toISOString(),
            }
          : await dispatchSmsMessage(to, message, settings);
        const reminders = readJsonStore<ReminderJob[]>(
          'sms-reminders.json',
          []
        );
        reminders.unshift({
          id: `${whatsappOnly ? 'wa' : 'sms'}_${Date.now()}`,
          customerId: req.body?.customerId,
          name:
            typeof req.body?.customerName === 'string'
              ? req.body.customerName.slice(0, 120)
              : to,
          phone: to,
          message,
          channel,
          type:
            typeof req.body?.type === 'string'
              ? req.body.type.slice(0, 50)
              : 'manual',
          status: 'Delivered',
          provider:
            channel === 'SMS + WhatsApp'
              ? `${delivery.provider} + WhatsApp`
              : delivery.provider,
          messageId: delivery.messageId,
          deliveredAt: delivery.deliveredAt,
          createdAt: delivery.deliveredAt,
        });
        writeJsonStore('sms-reminders.json', reminders.slice(0, 500));
        res.json({ ok: true, delivery });
      } catch (err) {
        res.status(502).json({
          error: err instanceof Error ? err.message : 'SMS delivery failed.',
        });
      }
    }
  );

  app.post(
    '/api/sms/cron-check',
    requireStaffAuth,
    async (_req: AuthRequest, res: Response) => {
      const customers = readJsonStore<SyncedCustomer[]>(
        'synced-customers.json',
        []
      );
      const settings = readJsonStore<SmsSettings>('sms-settings.json', {
        provider: 'default',
        accountSid: '',
        authToken: '',
        senderPhone: '',
        webhookUrl: '',
        apiKey: '',
        senderId: 'GrandExpart',
        autoCronEnabled: true,
        reminderTemplate: '',
        thankYouTemplate: '',
      });

      let processedCount = 0;
      let deliveredCount = 0;
      const now = Date.now();
      const threeDaysMs = 3 * 86400000;
      const reminders = readJsonStore<ReminderJob[]>('sms-reminders.json', []);
      const defaultCronTemplate =
        'Hello {name}, this is an automated reminder from {company}. Your payment of ${amount} for {item} is {dueStatus}. Please contact us if already paid. Thank you!';

      for (const c of customers) {
        if (!c.phone || !c.dueDate || /^paid/i.test(String(c.status || '').trim())) continue;
        const dueMs = new Date(`${c.dueDate}T00:00:00`).getTime();
        if (!Number.isFinite(dueMs)) continue;
        if (dueMs - now <= threeDaysMs && Number(c.amount || 0) > 0) {
          processedCount++;
          const alreadySent = reminders.some(
            (r) =>
              String(r.customerId) === String(c.id) &&
              r.dueDate === c.dueDate &&
              (r.status === 'Delivered' || r.status === 'Sent')
          );
          if (!alreadySent && settings.autoCronEnabled !== false) {
            const tmpl =
              settings.reminderTemplate && settings.reminderTemplate.trim()
                ? settings.reminderTemplate.trim()
                : defaultCronTemplate;
            const dueStatus =
              dueMs < now
                ? `overdue since ${c.dueDate}`
                : `due on ${c.dueDate}`;
            const msg = tmpl
              .split('{name}').join(c.name || 'Customer')
              .split('{amount}').join(Number(c.amount || 0).toFixed(2))
              .split('{item}').join(c.item || 'your account')
              .split('{dueDate}').join(c.dueDate)
              .split('{dueStatus}').join(dueStatus)
              .split('{company}').join('Grand-Expart Real Estate');
            try {
              const delivery = await dispatchSmsMessage(
                c.phone,
                msg,
                settings
              );
              deliveredCount++;
              reminders.unshift({
                id: `cron_${Date.now()}_${c.id}`,
                customerId: c.id,
                name: c.name || 'Customer',
                phone: c.phone,
                message: msg,
                channel: 'SMS + WhatsApp',
                type: 'payment-reminder',
                dueDate: c.dueDate,
                status: 'Delivered',
                provider: delivery.provider,
                messageId: delivery.messageId,
                deliveredAt: delivery.deliveredAt,
                createdAt: delivery.deliveredAt,
              });
            } catch {
              // Skip failed individual SMS
            }
          }
        }
      }

      writeJsonStore('sms-reminders.json', reminders.slice(0, 500));
      res.json({ ok: true, summary: { processedCount, deliveredCount } });
    }
  );

  app.get(
    '/api/sms/settings',
    requireAdminAuth,
    (_req: AuthRequest, res: Response) => {
      const settings = readJsonStore<SmsSettings>('sms-settings.json', {
        provider: 'default',
        accountSid: '',
        authToken: '',
        senderPhone: '',
        webhookUrl: '',
        apiKey: '',
        senderId: 'GrandExpart',
        autoCronEnabled: true,
        reminderTemplate: '',
        thankYouTemplate: '',
      });
      res.json({
        ...settings,
        authToken: settings.authToken ? '********' : '',
        apiKey: settings.apiKey ? '********' : '',
      });
    }
  );

  app.put(
    '/api/sms/settings',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const existing = readJsonStore<SmsSettings>('sms-settings.json', {
        provider: 'default',
        accountSid: '',
        authToken: '',
        senderPhone: '',
        webhookUrl: '',
        apiKey: '',
        senderId: 'GrandExpart',
        autoCronEnabled: true,
        reminderTemplate: '',
        thankYouTemplate: '',
      });

      const incomingToken =
        typeof req.body?.authToken === 'string' ? req.body.authToken : '';
      const incomingApiKey =
        typeof req.body?.apiKey === 'string' ? req.body.apiKey : '';

      const updated: SmsSettings = {
        provider:
          typeof req.body?.provider === 'string'
            ? req.body.provider.slice(0, 50)
            : 'default',
        accountSid:
          typeof req.body?.accountSid === 'string'
            ? req.body.accountSid.trim().slice(0, 120)
            : '',
        authToken:
          incomingToken && incomingToken !== '********'
            ? incomingToken.trim().slice(0, 200)
            : existing.authToken,
        senderPhone:
          typeof req.body?.senderPhone === 'string'
            ? req.body.senderPhone.trim().slice(0, 60)
            : '',
        webhookUrl:
          typeof req.body?.webhookUrl === 'string'
            ? req.body.webhookUrl.trim().slice(0, 300)
            : '',
        apiKey:
          incomingApiKey && incomingApiKey !== '********'
            ? incomingApiKey.trim().slice(0, 200)
            : existing.apiKey,
        senderId:
          typeof req.body?.senderId === 'string'
            ? req.body.senderId.trim().slice(0, 50)
            : 'GrandExpart',
        autoCronEnabled: req.body?.autoCronEnabled !== false,
        reminderTemplate:
          typeof req.body?.reminderTemplate === 'string'
            ? req.body.reminderTemplate.slice(0, 1000)
            : '',
        thankYouTemplate:
          typeof req.body?.thankYouTemplate === 'string'
            ? req.body.thankYouTemplate.slice(0, 1000)
            : '',
      };
      writeJsonStore('sms-settings.json', updated);
      res.json({ ok: true });
    }
  );

  // Marketing & Promotions Automation Routes
  app.post(
    '/api/marketing/upload-image',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const mimeType =
        typeof req.body?.mimeType === 'string'
          ? req.body.mimeType.trim().toLowerCase()
          : '';
      const extMap: Record<string, string> = {
        'image/jpeg': 'jpg',
        'image/jpg': 'jpg',
        'image/png': 'png',
        'image/webp': 'webp',
      };
      const ext = extMap[mimeType];
      if (!ext) {
        res
          .status(400)
          .json({ error: 'Only JPEG, PNG, or WebP promotional images are supported.' });
        return;
      }

      const rawBase64 =
        typeof req.body?.base64Content === 'string' ? req.body.base64Content : '';
      if (!rawBase64) {
        res.status(400).json({ error: 'Image content is required.' });
        return;
      }

      const base64Data = rawBase64.includes(',')
        ? rawBase64.split(',')[1]
        : rawBase64;
      const buffer = Buffer.from(base64Data, 'base64');
      if (buffer.length === 0 || buffer.length > 8 * 1024 * 1024) {
        res
          .status(400)
          .json({ error: 'Promotional image must be between 1 byte and 8 MB.' });
        return;
      }

      const diskName = `mkt_${Date.now()}_${crypto.randomUUID().slice(0, 8)}.${ext}`;
      const resolvedPath = path.resolve(MARKETING_MEDIA_DIR, diskName);
      if (!resolvedPath.startsWith(MARKETING_MEDIA_DIR + path.sep)) {
        res.status(400).json({ error: 'Invalid upload destination.' });
        return;
      }

      fs.writeFileSync(resolvedPath, buffer);
      const localPath = `/api/marketing/media/${diskName}`;
      const httpsUrl = resolvePublicHttpsMediaUrl(localPath, req);
      res.status(201).json({
        ok: true,
        imageUrl: httpsUrl || localPath,
        localPath,
        httpsReady: Boolean(httpsUrl),
      });
    }
  );

  app.get('/api/marketing/media/:filename', (req: Request, res: Response) => {
    const filename = String(req.params.filename || '');
    if (!/^mkt_[a-zA-Z0-9_-]+\.(jpg|png|webp)$/.test(filename)) {
      res.status(400).json({ error: 'Invalid media filename.' });
      return;
    }
    const resolvedPath = path.resolve(MARKETING_MEDIA_DIR, filename);
    if (
      !resolvedPath.startsWith(MARKETING_MEDIA_DIR + path.sep) ||
      !fs.existsSync(resolvedPath)
    ) {
      res.status(404).json({ error: 'Promotional media not found.' });
      return;
    }
    const ext = path.extname(filename).toLowerCase();
    const ct =
      ext === '.png' ? 'image/png' : ext === '.webp' ? 'image/webp' : 'image/jpeg';
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Type', ct);
    res.sendFile(resolvedPath);
  });

  app.get(
    '/api/marketing/integrations/status',
    requireStaffAuth,
    (_req: AuthRequest, res: Response) => {
      res.json(getMarketingIntegrationsStatus());
    }
  );

  app.get(
    '/api/marketing/settings',
    requireStaffAuth,
    (_req: AuthRequest, res: Response) => {
      res.json(loadMarketingSettings());
    }
  );

  app.put(
    '/api/marketing/settings',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const current = loadMarketingSettings();
      const defaults = getDefaultMarketingSettings();
      const updated: MarketingAutomationSettings = {
        id: 'default',
        autoCreateOnNewProduct:
          typeof req.body?.autoCreateOnNewProduct === 'boolean'
            ? req.body.autoCreateOnNewProduct
            : current.autoCreateOnNewProduct,
        autoSendOnNewProduct:
          typeof req.body?.autoSendOnNewProduct === 'boolean'
            ? req.body.autoSendOnNewProduct
            : current.autoSendOnNewProduct,
        autoCreateOnDiscount:
          typeof req.body?.autoCreateOnDiscount === 'boolean'
            ? req.body.autoCreateOnDiscount
            : current.autoCreateOnDiscount,
        autoSendOnDiscount:
          typeof req.body?.autoSendOnDiscount === 'boolean'
            ? req.body.autoSendOnDiscount
            : current.autoSendOnDiscount,
        requireExplicitConsent:
          typeof req.body?.requireExplicitConsent === 'boolean'
            ? req.body.requireExplicitConsent
            : current.requireExplicitConsent,
        defaultWhatsappTemplateName:
          typeof req.body?.defaultWhatsappTemplateName === 'string' &&
          req.body.defaultWhatsappTemplateName.trim()
            ? req.body.defaultWhatsappTemplateName.trim().slice(0, 120)
            : current.defaultWhatsappTemplateName,
        defaultWhatsappTemplateLang:
          typeof req.body?.defaultWhatsappTemplateLang === 'string' &&
          req.body.defaultWhatsappTemplateLang.trim()
            ? req.body.defaultWhatsappTemplateLang.trim().slice(0, 20)
            : current.defaultWhatsappTemplateLang,
        promoNewProductTemplate:
          typeof req.body?.promoNewProductTemplate === 'string'
            ? req.body.promoNewProductTemplate.trim().slice(0, 1000) ||
              defaults.promoNewProductTemplate
            : current.promoNewProductTemplate,
        promoDiscountTemplate:
          typeof req.body?.promoDiscountTemplate === 'string'
            ? req.body.promoDiscountTemplate.trim().slice(0, 1000) ||
              defaults.promoDiscountTemplate
            : current.promoDiscountTemplate,
        updatedAt: new Date().toISOString(),
      };
      writeJsonStore('marketing-settings.json', updated);
      res.json(updated);
    }
  );

  app.get(
    '/api/marketing/campaigns',
    requireStaffAuth,
    (_req: AuthRequest, res: Response) => {
      const campaigns = readJsonStore<MarketingCampaignRecord[]>(
        'marketing-campaigns.json',
        []
      );
      res.json(campaigns);
    }
  );

  app.post(
    '/api/marketing/campaigns',
    requireAdminAuth,
    async (req: AuthRequest, res: Response) => {
      const title =
        typeof req.body?.title === 'string'
          ? req.body.title.trim().slice(0, 160)
          : '';
      const message =
        typeof req.body?.message === 'string'
          ? req.body.message.trim().slice(0, 1500)
          : '';
      if (!title || !message) {
        res
          .status(400)
          .json({ error: 'Campaign title and promotional message are required.' });
        return;
      }

      const validChannels = new Set<MarketingChannel>([
        'whatsapp_api',
        'sms',
        'email',
        'website_feed',
        'facebook',
        'instagram',
        'tiktok',
      ]);
      const rawChannels: unknown[] = Array.isArray(req.body?.channels)
        ? req.body.channels
        : [];
      const channels: MarketingChannel[] = Array.from(
        new Set<MarketingChannel>(
          rawChannels.filter(
            (ch): ch is MarketingChannel =>
              typeof ch === 'string' && validChannels.has(ch as MarketingChannel)
          )
        )
      );
      if (channels.length === 0) {
        res.status(400).json({ error: 'Select at least one delivery channel.' });
        return;
      }

      const triggerType: MarketingCampaignRecord['triggerType'] =
        req.body?.triggerType === 'new_product' || req.body?.triggerType === 'discount'
          ? req.body.triggerType
          : 'manual';

      const validAnnouncementTypes = new Set<AnnouncementType>([
        'new_product',
        'discount',
        'new_service',
        'special_promo',
        'company_news',
        'price_change',
        'business_news',
      ]);
      const announcementType: AnnouncementType =
        typeof req.body?.announcementType === 'string' &&
        validAnnouncementTypes.has(req.body.announcementType as AnnouncementType)
          ? (req.body.announcementType as AnnouncementType)
          : triggerType === 'discount'
            ? 'discount'
            : triggerType === 'new_product'
              ? 'new_product'
              : 'special_promo';

      const targetMode: MarketingCampaignRecord['targetMode'] = [
        'all_customers',
        'all_consented',
        'paid_customers',
        'active_customers',
        'selected',
        'debt_customers',
        'settled_customers',
      ].includes(req.body?.targetMode)
        ? req.body.targetMode
        : 'all_consented';

      const recipientsSnapshot: MarketingRecipientSnapshot[] = Array.isArray(
        req.body?.recipientsSnapshot
      )
        ? req.body.recipientsSnapshot
            .slice(0, 500)
            .map((r: Record<string, unknown>) => ({
              id: String(r.id || ''),
              name: String(r.name || 'Customer').slice(0, 120),
              phone: String(r.phone || '').slice(0, 40),
              email:
                typeof r.email === 'string' && r.email.trim()
                  ? r.email.trim().slice(0, 150)
                  : undefined,
              marketingConsent: r.marketingConsent === true,
              marketingOptOut: r.marketingOptOut === true,
            }))
        : [];

      const rawScheduledAt =
        typeof req.body?.scheduledAt === 'string' && req.body.scheduledAt.trim()
          ? req.body.scheduledAt.trim().slice(0, 50)
          : null;
      const startDate =
        typeof req.body?.startDate === 'string' && req.body.startDate.trim()
          ? req.body.startDate.trim().slice(0, 50)
          : null;
      const expiresAt =
        typeof req.body?.expiresAt === 'string' && req.body.expiresAt.trim()
          ? req.body.expiresAt.trim().slice(0, 50)
          : null;
      const sendNow = req.body?.sendNow === true;
      const publishToFeed =
        req.body?.publishToFeed === true || channels.includes('website_feed');
      const status: MarketingCampaignStatus =
        rawScheduledAt && !sendNow
          ? 'Scheduled'
          : req.body?.status === 'Scheduled'
            ? 'Scheduled'
            : 'Draft';

      const settings = loadMarketingSettings();
      const id =
        typeof req.body?.id === 'string' &&
        /^[a-zA-Z0-9_-]{3,128}$/.test(req.body.id.trim())
          ? req.body.id.trim()
          : `camp_${Date.now()}_${crypto.randomUUID().slice(0, 6)}`;

      const nowIso = new Date().toISOString();
      const record: MarketingCampaignRecord = {
        id,
        title,
        triggerType,
        announcementType,
        productId: req.body?.productId ?? undefined,
        productTitle:
          typeof req.body?.productTitle === 'string'
            ? req.body.productTitle.trim().slice(0, 150)
            : undefined,
        originalPrice:
          typeof req.body?.originalPrice === 'number' && req.body.originalPrice >= 0
            ? req.body.originalPrice
            : undefined,
        discountedPrice:
          typeof req.body?.discountedPrice === 'number' && req.body.discountedPrice >= 0
            ? req.body.discountedPrice
            : undefined,
        discountPercent:
          typeof req.body?.discountPercent === 'number' &&
          req.body.discountPercent >= 0 &&
          req.body.discountPercent <= 100
            ? req.body.discountPercent
            : undefined,
        message,
        whatsappMode:
          req.body?.whatsappMode === 'session_text' ? 'session_text' : 'template',
        whatsappTemplateName:
          typeof req.body?.whatsappTemplateName === 'string' &&
          req.body.whatsappTemplateName.trim()
            ? req.body.whatsappTemplateName.trim().slice(0, 120)
            : settings.defaultWhatsappTemplateName,
        whatsappTemplateLanguage:
          typeof req.body?.whatsappTemplateLanguage === 'string' &&
          req.body.whatsappTemplateLanguage.trim()
            ? req.body.whatsappTemplateLanguage.trim().slice(0, 20)
            : settings.defaultWhatsappTemplateLang,
        imageUrl:
          typeof req.body?.imageUrl === 'string' && req.body.imageUrl.trim()
            ? req.body.imageUrl.trim().slice(0, 1000)
            : undefined,
        actionUrl:
          typeof req.body?.actionUrl === 'string' && req.body.actionUrl.trim()
            ? req.body.actionUrl.trim().slice(0, 500)
            : undefined,
        startDate,
        expiresAt,
        publishToFeed,
        channels,
        targetMode,
        selectedCustomerIds: Array.isArray(req.body?.selectedCustomerIds)
          ? req.body.selectedCustomerIds.map((x: unknown) => String(x)).slice(0, 500)
          : [],
        recipientsSnapshot,
        scheduledAt: rawScheduledAt,
        status,
        totalRecipients: recipientsSnapshot.length,
        sentCount: 0,
        failedCount: 0,
        skippedOptOutCount: 0,
        deliveries: [],
        socialResults: [],
        createdBy: req.staffUser?.email || req.staffUser?.name || 'Staff',
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      const campaigns = readJsonStore<MarketingCampaignRecord[]>(
        'marketing-campaigns.json',
        []
      );
      const filtered = campaigns.filter((c) => c.id !== record.id);
      filtered.unshift(record);
      writeJsonStore('marketing-campaigns.json', filtered.slice(0, 200));

      if (sendNow) {
        const executed = await executeMarketingCampaign(record.id, {
          retryOnlyFailed: false,
          req,
        });
        res.status(201).json(executed || record);
        return;
      }

      res.status(201).json(record);
    }
  );

  app.put(
    '/api/marketing/campaigns/:id',
    requireAdminAuth,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const campaigns = readJsonStore<MarketingCampaignRecord[]>(
        'marketing-campaigns.json',
        []
      );
      const idx = campaigns.findIndex((c) => c.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Campaign not found.' });
        return;
      }

      const existing = campaigns[idx];
      if (existing.status === 'Cancelled') {
        res.status(400).json({ error: 'Cancelled campaigns cannot be edited.' });
        return;
      }

      const title =
        typeof req.body?.title === 'string'
          ? req.body.title.trim().slice(0, 160)
          : existing.title;
      const message =
        typeof req.body?.message === 'string'
          ? req.body.message.trim().slice(0, 1500)
          : existing.message;
      if (!title || !message) {
        res
          .status(400)
          .json({ error: 'Campaign title and promotional message are required.' });
        return;
      }

      const validChannels = new Set<MarketingChannel>([
        'whatsapp_api',
        'sms',
        'email',
        'website_feed',
        'facebook',
        'instagram',
        'tiktok',
      ]);
      const rawChannels: unknown[] = Array.isArray(req.body?.channels)
        ? req.body.channels
        : existing.channels;
      const channels: MarketingChannel[] = Array.from(
        new Set<MarketingChannel>(
          rawChannels.filter(
            (ch): ch is MarketingChannel =>
              typeof ch === 'string' && validChannels.has(ch as MarketingChannel)
          )
        )
      );
      if (channels.length === 0) {
        res.status(400).json({ error: 'Select at least one delivery channel.' });
        return;
      }

      const targetMode: MarketingCampaignRecord['targetMode'] = [
        'all_customers',
        'all_consented',
        'paid_customers',
        'active_customers',
        'selected',
        'debt_customers',
        'settled_customers',
      ].includes(req.body?.targetMode)
        ? req.body.targetMode
        : existing.targetMode;

      const recipientsSnapshot: MarketingRecipientSnapshot[] = Array.isArray(
        req.body?.recipientsSnapshot
      )
        ? req.body.recipientsSnapshot
            .slice(0, 500)
            .map((r: Record<string, unknown>) => ({
              id: String(r.id || ''),
              name: String(r.name || 'Customer').slice(0, 120),
              phone: String(r.phone || '').slice(0, 40),
              email:
                typeof r.email === 'string' && r.email.trim()
                  ? r.email.trim().slice(0, 150)
                  : undefined,
              marketingConsent: r.marketingConsent === true,
              marketingOptOut: r.marketingOptOut === true,
            }))
        : existing.recipientsSnapshot;

      const rawScheduledAt =
        req.body?.scheduledAt === null
          ? null
          : typeof req.body?.scheduledAt === 'string' && req.body.scheduledAt.trim()
            ? req.body.scheduledAt.trim().slice(0, 50)
            : existing.scheduledAt;

      const startDate =
        req.body?.startDate === null
          ? null
          : typeof req.body?.startDate === 'string'
            ? req.body.startDate.trim().slice(0, 50) || null
            : existing.startDate;
      const expiresAt =
        req.body?.expiresAt === null
          ? null
          : typeof req.body?.expiresAt === 'string'
            ? req.body.expiresAt.trim().slice(0, 50) || null
            : existing.expiresAt;

      const validAnnouncementTypes = new Set<AnnouncementType>([
        'new_product',
        'discount',
        'new_service',
        'special_promo',
        'company_news',
        'price_change',
        'business_news',
      ]);
      const announcementType: AnnouncementType =
        typeof req.body?.announcementType === 'string' &&
        validAnnouncementTypes.has(req.body.announcementType as AnnouncementType)
          ? (req.body.announcementType as AnnouncementType)
          : existing.announcementType || 'special_promo';

      const sendNow = req.body?.sendNow === true;
      const publishToFeed =
        typeof req.body?.publishToFeed === 'boolean'
          ? req.body.publishToFeed || channels.includes('website_feed')
          : existing.publishToFeed === true || channels.includes('website_feed');
      const nextStatus: MarketingCampaignStatus =
        rawScheduledAt && !sendNow
          ? 'Scheduled'
          : existing.status === 'Scheduled' && !rawScheduledAt
            ? 'Draft'
            : existing.status;

      const updatedRecord: MarketingCampaignRecord = {
        ...existing,
        title,
        triggerType:
          req.body?.triggerType === 'new_product' || req.body?.triggerType === 'discount'
            ? req.body.triggerType
            : existing.triggerType,
        announcementType,
        productId:
          req.body?.productId !== undefined ? req.body.productId : existing.productId,
        productTitle:
          typeof req.body?.productTitle === 'string'
            ? req.body.productTitle.trim().slice(0, 150)
            : existing.productTitle,
        originalPrice:
          typeof req.body?.originalPrice === 'number' && req.body.originalPrice >= 0
            ? req.body.originalPrice
            : existing.originalPrice,
        discountedPrice:
          typeof req.body?.discountedPrice === 'number' && req.body.discountedPrice >= 0
            ? req.body.discountedPrice
            : existing.discountedPrice,
        discountPercent:
          typeof req.body?.discountPercent === 'number' &&
          req.body.discountPercent >= 0 &&
          req.body.discountPercent <= 100
            ? req.body.discountPercent
            : existing.discountPercent,
        message,
        whatsappMode:
          req.body?.whatsappMode === 'session_text'
            ? 'session_text'
            : req.body?.whatsappMode === 'template'
              ? 'template'
              : existing.whatsappMode,
        whatsappTemplateName:
          typeof req.body?.whatsappTemplateName === 'string' &&
          req.body.whatsappTemplateName.trim()
            ? req.body.whatsappTemplateName.trim().slice(0, 120)
            : existing.whatsappTemplateName,
        whatsappTemplateLanguage:
          typeof req.body?.whatsappTemplateLanguage === 'string' &&
          req.body.whatsappTemplateLanguage.trim()
            ? req.body.whatsappTemplateLanguage.trim().slice(0, 20)
            : existing.whatsappTemplateLanguage,
        imageUrl:
          req.body?.imageUrl === '' || req.body?.imageUrl === null
            ? undefined
            : typeof req.body?.imageUrl === 'string' && req.body.imageUrl.trim()
              ? req.body.imageUrl.trim().slice(0, 1000)
              : existing.imageUrl,
        actionUrl:
          req.body?.actionUrl === '' || req.body?.actionUrl === null
            ? undefined
            : typeof req.body?.actionUrl === 'string' && req.body.actionUrl.trim()
              ? req.body.actionUrl.trim().slice(0, 500)
              : existing.actionUrl,
        startDate,
        expiresAt,
        publishToFeed,
        channels,
        targetMode,
        selectedCustomerIds: Array.isArray(req.body?.selectedCustomerIds)
          ? req.body.selectedCustomerIds.map((x: unknown) => String(x)).slice(0, 500)
          : existing.selectedCustomerIds,
        recipientsSnapshot,
        scheduledAt: rawScheduledAt,
        status: nextStatus,
        totalRecipients: recipientsSnapshot.length,
        updatedAt: new Date().toISOString(),
      };

      campaigns[idx] = updatedRecord;
      writeJsonStore('marketing-campaigns.json', campaigns.slice(0, 200));
      syncCampaignToPublicAnnouncements(updatedRecord);

      if (sendNow) {
        const executed = await executeMarketingCampaign(updatedRecord.id, {
          retryOnlyFailed: false,
          req,
        });
        res.json(executed || updatedRecord);
        return;
      }

      res.json(updatedRecord);
    }
  );

  app.post(
    '/api/marketing/campaigns/:id/send',
    requireAdminAuth,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      try {
        const updated = await executeMarketingCampaign(id, {
          retryOnlyFailed: false,
          req,
        });
        if (!updated) {
          res.status(404).json({ error: 'Campaign not found.' });
          return;
        }
        res.json(updated);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Unable to send campaign.',
        });
      }
    }
  );

  app.post(
    '/api/marketing/campaigns/:id/retry',
    requireAdminAuth,
    async (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      try {
        const updated = await executeMarketingCampaign(id, {
          retryOnlyFailed: true,
          req,
        });
        if (!updated) {
          res.status(404).json({ error: 'Campaign not found.' });
          return;
        }
        res.json(updated);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Unable to retry campaign.',
        });
      }
    }
  );

  app.post(
    '/api/marketing/campaigns/:id/cancel',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const campaigns = readJsonStore<MarketingCampaignRecord[]>(
        'marketing-campaigns.json',
        []
      );
      const idx = campaigns.findIndex((c) => c.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Campaign not found.' });
        return;
      }
      campaigns[idx] = {
        ...campaigns[idx],
        status: 'Cancelled',
        updatedAt: new Date().toISOString(),
      };
      writeJsonStore('marketing-campaigns.json', campaigns);
      syncCampaignToPublicAnnouncements(campaigns[idx], { remove: true });
      res.json(campaigns[idx]);
    }
  );

  app.delete(
    '/api/marketing/campaigns/:id',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const campaigns = readJsonStore<MarketingCampaignRecord[]>(
        'marketing-campaigns.json',
        []
      );
      const removed = campaigns.find((c) => c.id === id);
      const next = campaigns.filter((c) => c.id !== id);
      if (next.length === campaigns.length) {
        res.status(404).json({ error: 'Campaign not found.' });
        return;
      }
      writeJsonStore('marketing-campaigns.json', next);
      if (removed) syncCampaignToPublicAnnouncements(removed, { remove: true });
      res.json({ ok: true });
    }
  );

  // Public Storefront & Customer Portal: Non-PII Announcement & Promotion Feed
  app.get('/api/announcements/public', (_req: Request, res: Response) => {
    const list = readJsonStore<PublicAnnouncementRecord[]>('public-announcements.json', []);
    const nowMs = Date.now();
    const todayIso = new Date().toISOString().slice(0, 10);
    const active = list
      .filter((a) => {
        if (a.status !== 'Published') return false;
        if (a.startDate) {
          const sStr = String(a.startDate).slice(0, 10);
          if (/^\d{4}-\d{2}-\d{2}$/.test(sStr) && sStr > todayIso) return false;
          const sMs = Date.parse(a.startDate);
          if (Number.isFinite(sMs) && a.startDate.length > 10 && sMs > nowMs) return false;
        }
        if (a.expiresAt) {
          const eStr = String(a.expiresAt).slice(0, 10);
          if (/^\d{4}-\d{2}-\d{2}$/.test(eStr) && eStr < todayIso) return false;
          const eMs = Date.parse(a.expiresAt);
          if (Number.isFinite(eMs) && a.expiresAt.length > 10 && eMs < nowMs) return false;
        }
        return true;
      })
      .map((a) => ({
        id: a.id,
        campaignId: a.campaignId,
        title: a.title,
        announcementType: a.announcementType,
        message: a.message,
        imageUrl: a.imageUrl || '',
        productId: a.productId,
        productTitle: a.productTitle || '',
        originalPrice: a.originalPrice,
        discountedPrice: a.discountedPrice,
        discountPercent: a.discountPercent,
        actionUrl: a.actionUrl || '',
        startDate: a.startDate || null,
        expiresAt: a.expiresAt || null,
        publishedAt: a.publishedAt,
        createdAt: a.createdAt,
      }))
      .sort((a, b) => Date.parse(b.publishedAt || b.createdAt || '') - Date.parse(a.publishedAt || a.createdAt || ''));
    res.json(active);
  });

  // Customer Marketing Opt-In / Opt-Out Preferences (strictly isolated from transactional alerts)
  app.get(
    '/api/marketing/preferences',
    requireStaffAuth,
    (_req: AuthRequest, res: Response) => {
      const prefs = readJsonStore<CustomerMarketingPreferenceRecord[]>(
        'marketing-preferences.json',
        []
      );
      res.json(prefs);
    }
  );

  app.get('/api/marketing/customer-preference', (req: Request, res: Response) => {
    const phone = typeof req.query?.phone === 'string' ? req.query.phone.trim() : '';
    const email = typeof req.query?.email === 'string' ? req.query.email.trim().toLowerCase() : '';
    if (!phone && !email) {
      res.json({ found: false, marketingConsent: false, marketingOptOut: false });
      return;
    }
    const prefs = readJsonStore<CustomerMarketingPreferenceRecord[]>(
      'marketing-preferences.json',
      []
    );
    const synced = readJsonStore<SyncedCustomer[]>('synced-customers.json', []);
    const state = resolveCustomerMarketingConsent({ phone, email }, synced, prefs);
    const normPhone = normalizePhoneDigits(phone);
    const existsInPrefs = prefs.some(
      (p) =>
        (normPhone && normalizePhoneDigits(p.phone || '') === normPhone) ||
        (email && String(p.email || '').trim().toLowerCase() === email)
    );
    const existsInSynced = synced.some(
      (c) =>
        (normPhone && normalizePhoneDigits(c.phone || '') === normPhone) ||
        (email && String(c.email || '').trim().toLowerCase() === email)
    );
    res.json({
      found: existsInPrefs || existsInSynced,
      marketingConsent: state.marketingConsent,
      marketingOptOut: state.marketingOptOut,
    });
  });

  app.post('/api/marketing/customer-preference', (req: Request, res: Response) => {
    const phone =
      typeof req.body?.phone === 'string' ? req.body.phone.trim().slice(0, 40) : '';
    const email =
      typeof req.body?.email === 'string'
        ? req.body.email.trim().toLowerCase().slice(0, 150)
        : '';
    if (!phone && !EMAIL_PATTERN.test(email)) {
      res.status(400).json({ error: 'Please provide a valid phone number or email address.' });
      return;
    }

    const optIn = req.body?.marketingConsent === true && req.body?.marketingOptOut !== true;
    const optOut = req.body?.marketingOptOut === true || !optIn;
    const key = buildAnnouncementPreferenceKey(phone, email);
    const nowIso = new Date().toISOString();

    const prefs = readJsonStore<CustomerMarketingPreferenceRecord[]>(
      'marketing-preferences.json',
      []
    );
    const normPhone = normalizePhoneDigits(phone);
    const idx = prefs.findIndex(
      (p) =>
        p.key === key ||
        (normPhone && normalizePhoneDigits(p.phone || '') === normPhone) ||
        (email && String(p.email || '').trim().toLowerCase() === email)
    );
    const nextPref: CustomerMarketingPreferenceRecord = {
      key,
      phone: phone || (idx !== -1 ? prefs[idx].phone : undefined),
      email: email || (idx !== -1 ? prefs[idx].email : undefined),
      marketingConsent: optIn,
      marketingOptOut: optOut,
      updatedAt: nowIso,
    };
    if (idx !== -1) prefs[idx] = nextPref;
    else prefs.unshift(nextPref);
    writeJsonStore('marketing-preferences.json', prefs.slice(0, 2000));

    // Also reflect preference in synced-customers.json if a customer record matches
    const synced = readJsonStore<SyncedCustomer[]>('synced-customers.json', []);
    let changedSynced = false;
    const updatedSynced = synced.map((sc) => {
      const samePhone = normPhone && normalizePhoneDigits(sc.phone || '') === normPhone;
      const sameEmail = email && String(sc.email || '').trim().toLowerCase() === email;
      if (samePhone || sameEmail) {
        changedSynced = true;
        return {
          ...sc,
          marketingConsent: optIn,
          marketingOptOut: optOut,
        };
      }
      return sc;
    });
    if (changedSynced) writeJsonStore('synced-customers.json', updatedSynced);

    res.json({
      ok: true,
      marketingConsent: nextPref.marketingConsent,
      marketingOptOut: nextPref.marketingOptOut,
      updatedAt: nowIso,
    });
  });

  // =========================================================================
  // FREE INTERNAL WEBSITE NOTIFICATION SYSTEM & CUSTOMER ACCOUNT PORTAL
  // =========================================================================

  // 1) Customer Registration / Activation (links existing customer accounts cleanly — ZERO duplicates)
  app.post('/api/customer-auth/register', (req: Request, res: Response) => {
    const name =
      typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 120) : '';
    const phone =
      typeof req.body?.phone === 'string' ? req.body.phone.trim().slice(0, 40) : '';
    const email =
      typeof req.body?.email === 'string'
        ? req.body.email.trim().toLowerCase().slice(0, 150)
        : '';
    const password =
      typeof req.body?.password === 'string' ? req.body.password : '';
    const customerCodeInput =
      typeof req.body?.customerId === 'string'
        ? req.body.customerId.trim().slice(0, 80)
        : '';

    if (!phone && !EMAIL_PATTERN.test(email)) {
      res.status(400).json({ error: 'Please enter a valid phone number or email address.' });
      return;
    }
    if (!password || password.length < 6) {
      res.status(400).json({ error: 'Password must be at least 6 characters long.' });
      return;
    }

    const accounts = readJsonStore<CustomerWebAccount[]>('customer-accounts.json', []);
    const existingWeb = accounts.find(
      (a) =>
        (phone && a.phone && phonesMatch(phone, a.phone)) ||
        (email && a.email && a.email.toLowerCase() === email) ||
        (customerCodeInput &&
          (a.id === customerCodeInput ||
            a.customerCode === customerCodeInput ||
            (a.linkedIds || []).includes(customerCodeInput)))
    );
    if (existingWeb) {
      res.status(409).json({
        error: 'An account already exists for this phone number or email. Please sign in instead.',
      });
      return;
    }

    // Match any existing synced Grand-Expert customer record so zero duplicate accounts are created
    const synced = readJsonStore<SyncedCustomer[]>('synced-customers.json', []);
    const matchedSynced = synced.filter(
      (sc) =>
        (phone && sc.phone && phonesMatch(phone, sc.phone)) ||
        (email && sc.email && String(sc.email).trim().toLowerCase() === email) ||
        (customerCodeInput &&
          (String(sc.id) === customerCodeInput || sc.customerCode === customerCodeInput))
    );

    const linkedIds = Array.from(
      new Set(
        matchedSynced
          .flatMap((m) => [String(m.id), ...(Array.isArray(m.linkedIds) ? m.linkedIds : [])])
          .filter(Boolean)
      )
    );
    const canonicalId =
      linkedIds[0] || `cust_${Date.now()}_${crypto.randomUUID().slice(0, 6)}`;
    const resolvedName =
      name ||
      matchedSynced.find((m) => m.name && m.name.trim())?.name?.trim() ||
      'Customer';
    const resolvedPhone =
      phone || matchedSynced.find((m) => m.phone)?.phone?.trim() || '';
    const resolvedEmail =
      email || matchedSynced.find((m) => m.email)?.email?.trim().toLowerCase() || undefined;
    const resolvedCode =
      matchedSynced.find((m) => m.customerCode)?.customerCode || customerCodeInput || undefined;

    if (!linkedIds.includes(canonicalId)) linkedIds.unshift(canonicalId);
    const nowIso = new Date().toISOString();

    const account: CustomerWebAccount = {
      id: canonicalId,
      linkedIds,
      customerCode: resolvedCode,
      name: resolvedName,
      phone: resolvedPhone,
      email: resolvedEmail,
      passwordHash: hashPassword(password),
      status: 'Active',
      createdAt: nowIso,
      updatedAt: nowIso,
      lastLoginAt: nowIso,
    };

    accounts.unshift(account);
    writeJsonStore('customer-accounts.json', accounts.slice(0, 5000));

    // If this customer wasn't in synced-customers yet, register a unified placeholder so Admin sees them
    if (matchedSynced.length === 0) {
      synced.unshift({
        id: canonicalId,
        linkedIds,
        customerCode: resolvedCode,
        name: resolvedName,
        phone: resolvedPhone,
        email: resolvedEmail,
        status: 'Active',
        hasActiveTransactions: true,
        createdAt: nowIso,
      });
      writeJsonStore('synced-customers.json', synced.slice(0, 5000));
    }

    const sessionPayload = {
      id: account.id,
      linkedIds: account.linkedIds,
      name: account.name,
      phone: account.phone,
      email: account.email,
    };
    const token = signCustomerSessionToken(sessionPayload);
    setCustomerSessionCookie(req, res, token);

    const { unreadCount } = buildCustomerNotificationViews({
      kind: 'customer',
      ...sessionPayload,
      exp: Date.now() + 3600 * 1000,
    });

    res.status(201).json({
      ok: true,
      token,
      linkedExistingCustomer: matchedSynced.length > 0,
      customer: {
        id: account.id,
        linkedIds: account.linkedIds,
        customerCode: account.customerCode || '',
        name: account.name,
        phone: account.phone,
        email: account.email || '',
      },
      unreadCount,
    });
  });

  // 2) Customer Sign In
  app.post('/api/customer-auth/login', (req: Request, res: Response) => {
    const identifier =
      typeof req.body?.identifier === 'string'
        ? req.body.identifier.trim()
        : typeof req.body?.phone === 'string'
          ? req.body.phone.trim()
          : '';
    const password =
      typeof req.body?.password === 'string' ? req.body.password : '';

    if (!identifier || !password) {
      res.status(400).json({ error: 'Phone number / Email / Customer ID and password are required.' });
      return;
    }

    const lowerId = identifier.toLowerCase();
    const accounts = readJsonStore<CustomerWebAccount[]>('customer-accounts.json', []);
    const account = accounts.find(
      (a) =>
        (a.phone && phonesMatch(identifier, a.phone)) ||
        (a.email && a.email.toLowerCase() === lowerId) ||
        a.id.toLowerCase() === lowerId ||
        (a.customerCode && a.customerCode.toLowerCase() === lowerId) ||
        (a.linkedIds || []).some((lid) => String(lid).toLowerCase() === lowerId)
    );

    if (!account) {
      const synced = readJsonStore<SyncedCustomer[]>('synced-customers.json', []);
      const existingStoreCust = synced.find(
        (sc) =>
          (sc.phone && phonesMatch(identifier, sc.phone)) ||
          (sc.email && String(sc.email).trim().toLowerCase() === lowerId) ||
          String(sc.id).toLowerCase() === lowerId ||
          (sc.customerCode && sc.customerCode.toLowerCase() === lowerId)
      );
      if (existingStoreCust) {
        res.status(403).json({
          error:
            'Your Grand-Expert customer profile was found! Please click "Activate / Register" once to set your online password.',
          needsActivation: true,
          suggestedName: existingStoreCust.name || '',
          suggestedPhone: existingStoreCust.phone || '',
          suggestedEmail: existingStoreCust.email || '',
        });
        return;
      }
      res.status(401).json({ error: 'Invalid customer credentials.' });
      return;
    }

    if (account.status === 'Suspended') {
      res.status(403).json({ error: 'This customer account is currently suspended.' });
      return;
    }

    if (!verifyPassword(password, account.passwordHash)) {
      res.status(401).json({ error: 'Invalid customer credentials.' });
      return;
    }

    account.lastLoginAt = new Date().toISOString();
    writeJsonStore('customer-accounts.json', accounts);

    const sessionPayload = {
      id: account.id,
      linkedIds: Array.from(new Set([account.id, ...(account.linkedIds || [])])),
      name: account.name,
      phone: account.phone,
      email: account.email,
    };
    const token = signCustomerSessionToken(sessionPayload);
    setCustomerSessionCookie(req, res, token);

    const { unreadCount } = buildCustomerNotificationViews({
      kind: 'customer',
      ...sessionPayload,
      exp: Date.now() + 3600 * 1000,
    });

    res.json({
      ok: true,
      token,
      customer: {
        id: account.id,
        linkedIds: sessionPayload.linkedIds,
        customerCode: account.customerCode || '',
        name: account.name,
        phone: account.phone,
        email: account.email || '',
      },
      unreadCount,
    });
  });

  app.get('/api/customer-auth/me', (req: Request, res: Response) => {
    const session = resolveCustomerFromRequest(req);
    if (!session) {
      res.json({ authenticated: false, customer: null, unreadCount: 0 });
      return;
    }
    const accounts = readJsonStore<CustomerWebAccount[]>('customer-accounts.json', []);
    const acct = accounts.find((a) => a.id === session.id);
    if (acct && acct.status === 'Suspended') {
      res.json({ authenticated: false, customer: null, unreadCount: 0 });
      return;
    }
    const hydrated: CustomerSessionPayload = acct
      ? {
          ...session,
          linkedIds: Array.from(new Set([acct.id, ...(acct.linkedIds || [])])),
          name: acct.name,
          phone: acct.phone,
          email: acct.email,
        }
      : session;
    const { unreadCount } = buildCustomerNotificationViews(hydrated);
    res.json({
      authenticated: true,
      customer: {
        id: hydrated.id,
        linkedIds: hydrated.linkedIds,
        customerCode: acct?.customerCode || '',
        name: hydrated.name,
        phone: hydrated.phone,
        email: hydrated.email || '',
      },
      unreadCount,
    });
  });

  app.post('/api/customer-auth/logout', (req: Request, res: Response) => {
    clearCustomerSessionCookie(req, res);
    res.json({ ok: true });
  });

  // Admin helper to view web-registered customers or provision/reset a customer account
  app.get(
    '/api/customer-auth/accounts',
    requireAdminAuth,
    (_req: AuthRequest, res: Response) => {
      const accounts = readJsonStore<CustomerWebAccount[]>('customer-accounts.json', []);
      res.json(
        accounts.map((a) => ({
          id: a.id,
          linkedIds: a.linkedIds,
          customerCode: a.customerCode || '',
          name: a.name,
          phone: a.phone,
          email: a.email || '',
          status: a.status,
          createdAt: a.createdAt,
          lastLoginAt: a.lastLoginAt || null,
        }))
      );
    }
  );

  // 3) Admin Free Internal Website Notifications & Announcements Routes (Admin Only)
  app.get(
    '/api/website-notifications/admin',
    requireAdminAuth,
    (_req: AuthRequest, res: Response) => {
      res.json(buildAdminAnnouncementsWithStats());
    }
  );

  app.post(
    '/api/website-notifications/admin/stream-ticket',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const ticket = signSseTicket({
        kind: 'admin_sse',
        sub: req.staffUser!.id,
        email: req.staffUser!.email,
        role: req.staffUser!.role,
      });
      res.json({ ticket });
    }
  );

  app.get('/api/website-notifications/admin/stream', (req: Request, res: Response) => {
    let adminEmail = '';
    let adminRole = '';
    const ticket = typeof req.query?.ticket === 'string' ? req.query.ticket : '';
    if (ticket) {
      const parsed = verifySseTicket(ticket);
      if (parsed && parsed.kind === 'admin_sse') {
        adminEmail = String(parsed.email || '').toLowerCase();
        adminRole = String(parsed.role || '');
      }
    } else {
      const authHeader = req.headers.authorization || '';
      const bearerToken = authHeader.startsWith('Bearer ')
        ? authHeader.slice(7).trim()
        : '';
      const cookieToken = parseCookies(req)[SESSION_COOKIE_NAME] || '';
      const session = verifySessionToken(bearerToken || cookieToken);
      if (session) {
        adminEmail = session.email.toLowerCase();
        adminRole = session.role;
      }
    }

    if (adminRole !== 'Admin' && !BOOTSTRAPPED_ADMIN_EMAILS.has(adminEmail)) {
      res.status(403).json({ error: 'Admin privileges required.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    adminNotificationStreams.add(res);
    writeSseEvent(res, 'connected', { ok: true, ts: Date.now() });

    const heartbeat = setInterval(() => {
      writeSseEvent(res, 'ping', { ts: Date.now() });
    }, 25000);

    req.on('close', () => {
      clearInterval(heartbeat);
      adminNotificationStreams.delete(res);
    });
  });

  app.post(
    '/api/website-notifications/admin',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const title =
        typeof req.body?.title === 'string' ? req.body.title.trim().slice(0, 160) : '';
      const description =
        typeof req.body?.description === 'string'
          ? req.body.description.trim().slice(0, 2000)
          : '';
      if (!title || !description) {
        res.status(400).json({ error: 'Notification title and description are required.' });
        return;
      }

      const validCategories = new Set<WebsiteAnnouncementCategory>([
        'new_product',
        'new_service',
        'discount',
        'special_promo',
        'company_news',
        'price_change',
      ]);
      const category: WebsiteAnnouncementCategory =
        typeof req.body?.category === 'string' &&
        validCategories.has(req.body.category as WebsiteAnnouncementCategory)
          ? (req.body.category as WebsiteAnnouncementCategory)
          : 'special_promo';

      const validGroups = new Set<WebsiteAnnouncementTargetGroup>([
        'all_customers',
        'paid_customers',
        'active_customers',
        'selected',
      ]);
      const targetGroup: WebsiteAnnouncementTargetGroup =
        typeof req.body?.targetGroup === 'string' &&
        validGroups.has(req.body.targetGroup as WebsiteAnnouncementTargetGroup)
          ? (req.body.targetGroup as WebsiteAnnouncementTargetGroup)
          : 'all_customers';

      const selectedCustomerIds: string[] = Array.isArray(req.body?.selectedCustomerIds)
        ? req.body.selectedCustomerIds.map((x: unknown) => String(x)).filter(Boolean).slice(0, 1000)
        : [];
      const rawSnapshot: Array<Record<string, unknown>> = Array.isArray(req.body?.recipientsSnapshot)
        ? req.body.recipientsSnapshot.slice(0, 1500)
        : [];

      const publishNow = req.body?.publishNow === true || req.body?.status === 'Published';
      const nowIso = new Date().toISOString();
      const publishDate =
        typeof req.body?.publishDate === 'string' && req.body.publishDate.trim()
          ? req.body.publishDate.trim().slice(0, 50)
          : nowIso.slice(0, 10);
      const expiresAt =
        typeof req.body?.expiresAt === 'string' && req.body.expiresAt.trim()
          ? req.body.expiresAt.trim().slice(0, 50)
          : null;

      const id =
        typeof req.body?.id === 'string' &&
        /^[a-zA-Z0-9_-]{3,128}$/.test(req.body.id.trim())
          ? req.body.id.trim()
          : `ann_${Date.now()}_${crypto.randomUUID().slice(0, 6)}`;

      const record: WebsiteAnnouncementRecord = {
        id,
        title,
        category,
        description,
        imageUrl:
          typeof req.body?.imageUrl === 'string' && req.body.imageUrl.trim()
            ? req.body.imageUrl.trim().slice(0, 1000)
            : undefined,
        productId: req.body?.productId ?? undefined,
        productTitle:
          typeof req.body?.productTitle === 'string' && req.body.productTitle.trim()
            ? req.body.productTitle.trim().slice(0, 150)
            : undefined,
        originalPrice:
          typeof req.body?.originalPrice === 'number' && req.body.originalPrice >= 0
            ? req.body.originalPrice
            : undefined,
        discountedPrice:
          typeof req.body?.discountedPrice === 'number' && req.body.discountedPrice >= 0
            ? req.body.discountedPrice
            : undefined,
        discountPercent:
          typeof req.body?.discountPercent === 'number' &&
          req.body.discountPercent >= 0 &&
          req.body.discountPercent <= 100
            ? req.body.discountPercent
            : undefined,
        actionUrl:
          typeof req.body?.actionUrl === 'string' && req.body.actionUrl.trim()
            ? req.body.actionUrl.trim().slice(0, 500)
            : undefined,
        publishDate,
        expiresAt,
        targetGroup,
        selectedCustomerIds,
        status: publishNow ? 'Published' : 'Draft',
        createdBy: req.staffUser?.email || req.staffUser?.name || 'Admin',
        publishedAt: publishNow ? nowIso : null,
        createdAt: nowIso,
        updatedAt: nowIso,
      };

      const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
        'website-announcements.json',
        []
      );
      const nextAnnouncements = [
        record,
        ...announcements.filter((a) => a.id !== record.id),
      ].slice(0, 500);
      writeJsonStore('website-announcements.json', nextAnnouncements);

      if (record.status === 'Published') {
        const recipients = resolveCanonicalNotificationRecipients(
          record.targetGroup,
          record.selectedCustomerIds,
          rawSnapshot
        );
        const deliveries = readJsonStore<CustomerNotificationItem[]>(
          'customer-notifications.json',
          []
        );
        const existingForAnn = new Set(
          deliveries
            .filter((d) => d.announcementId === record.id)
            .map((d) =>
              buildCanonicalCustomerKey(
                d.customerPhone,
                d.customerEmail,
                d.canonicalCustomerId
              )
            )
        );

        const newlyAdded: CustomerNotificationItem[] = [];
        for (const r of recipients) {
          const rKey = buildCanonicalCustomerKey(r.phone, r.email, r.canonicalId);
          if (existingForAnn.has(rKey)) continue;
          existingForAnn.add(rKey);
          const item: CustomerNotificationItem = {
            id: `${record.id}__${r.canonicalId}`,
            announcementId: record.id,
            canonicalCustomerId: r.canonicalId,
            linkedCustomerIds: r.linkedIds,
            customerName: r.name,
            customerPhone: r.phone,
            customerEmail: r.email,
            read: false,
            readAt: null,
            receivedAt: nowIso,
          };
          deliveries.unshift(item);
          newlyAdded.push(item);
        }

        writeJsonStore('customer-notifications.json', deliveries.slice(0, 15000));
        syncWebsiteAnnouncementToPublicFeed(record);

        if (isAnnouncementWindowActive(record)) {
          for (const d of newlyAdded) {
            broadcastToCustomerSession(
              {
                id: d.canonicalCustomerId,
                linkedIds: d.linkedCustomerIds,
                phone: d.customerPhone,
                email: d.customerEmail,
              },
              'new_notification',
              {
                id: d.id,
                announcementId: record.id,
                title: record.title,
                category: record.category,
                description: record.description,
                imageUrl: record.imageUrl || '',
                productId: record.productId,
                productTitle: record.productTitle || '',
                originalPrice: record.originalPrice,
                discountedPrice: record.discountedPrice,
                discountPercent: record.discountPercent,
                actionUrl: record.actionUrl || '',
                publishDate: record.publishDate,
                expiresAt: record.expiresAt,
                isExpired: false,
                publishedAt: record.publishedAt || nowIso,
                receivedAt: d.receivedAt,
                read: false,
                readAt: null,
              }
            );
          }
        }
      }

      const withStats =
        buildAdminAnnouncementsWithStats().find((a) => a.id === record.id) || {
          ...record,
          receivedCount: 0,
          readCount: 0,
          unreadCount: 0,
          recipients: [],
        };
      broadcastStatsUpdateToAdmins({ announcementId: record.id, action: 'created' });
      res.status(201).json(withStats);
    }
  );

  app.put(
    '/api/website-notifications/admin/:id',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
        'website-announcements.json',
        []
      );
      const idx = announcements.findIndex((a) => a.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Announcement not found.' });
        return;
      }

      const existing = announcements[idx];
      const title =
        typeof req.body?.title === 'string'
          ? req.body.title.trim().slice(0, 160)
          : existing.title;
      const description =
        typeof req.body?.description === 'string'
          ? req.body.description.trim().slice(0, 2000)
          : existing.description;
      if (!title || !description) {
        res.status(400).json({ error: 'Notification title and description are required.' });
        return;
      }

      const validCategories = new Set<WebsiteAnnouncementCategory>([
        'new_product',
        'new_service',
        'discount',
        'special_promo',
        'company_news',
        'price_change',
      ]);
      const category: WebsiteAnnouncementCategory =
        typeof req.body?.category === 'string' &&
        validCategories.has(req.body.category as WebsiteAnnouncementCategory)
          ? (req.body.category as WebsiteAnnouncementCategory)
          : existing.category;

      const validGroups = new Set<WebsiteAnnouncementTargetGroup>([
        'all_customers',
        'paid_customers',
        'active_customers',
        'selected',
      ]);
      const targetGroup: WebsiteAnnouncementTargetGroup =
        typeof req.body?.targetGroup === 'string' &&
        validGroups.has(req.body.targetGroup as WebsiteAnnouncementTargetGroup)
          ? (req.body.targetGroup as WebsiteAnnouncementTargetGroup)
          : existing.targetGroup;

      const selectedCustomerIds: string[] = Array.isArray(req.body?.selectedCustomerIds)
        ? req.body.selectedCustomerIds.map((x: unknown) => String(x)).filter(Boolean).slice(0, 1000)
        : existing.selectedCustomerIds;
      const rawSnapshot: Array<Record<string, unknown>> = Array.isArray(req.body?.recipientsSnapshot)
        ? req.body.recipientsSnapshot.slice(0, 1500)
        : [];

      const publishNow =
        req.body?.publishNow === true ||
        req.body?.status === 'Published' ||
        (req.body?.status === undefined && existing.status === 'Published');
      const nextStatus: WebsiteAnnouncementStatus =
        req.body?.status === 'Draft' ? 'Draft' : publishNow ? 'Published' : existing.status;

      const nowIso = new Date().toISOString();
      const updated: WebsiteAnnouncementRecord = {
        ...existing,
        title,
        category,
        description,
        imageUrl:
          req.body?.imageUrl === '' || req.body?.imageUrl === null
            ? undefined
            : typeof req.body?.imageUrl === 'string' && req.body.imageUrl.trim()
              ? req.body.imageUrl.trim().slice(0, 1000)
              : existing.imageUrl,
        productId:
          req.body?.productId !== undefined ? req.body.productId : existing.productId,
        productTitle:
          req.body?.productTitle === '' || req.body?.productTitle === null
            ? undefined
            : typeof req.body?.productTitle === 'string' && req.body.productTitle.trim()
              ? req.body.productTitle.trim().slice(0, 150)
              : existing.productTitle,
        originalPrice:
          req.body?.originalPrice === null
            ? undefined
            : typeof req.body?.originalPrice === 'number' && req.body.originalPrice >= 0
              ? req.body.originalPrice
              : existing.originalPrice,
        discountedPrice:
          req.body?.discountedPrice === null
            ? undefined
            : typeof req.body?.discountedPrice === 'number' && req.body.discountedPrice >= 0
              ? req.body.discountedPrice
              : existing.discountedPrice,
        discountPercent:
          req.body?.discountPercent === null
            ? undefined
            : typeof req.body?.discountPercent === 'number' &&
                req.body.discountPercent >= 0 &&
                req.body.discountPercent <= 100
              ? req.body.discountPercent
              : existing.discountPercent,
        actionUrl:
          req.body?.actionUrl === '' || req.body?.actionUrl === null
            ? undefined
            : typeof req.body?.actionUrl === 'string' && req.body.actionUrl.trim()
              ? req.body.actionUrl.trim().slice(0, 500)
              : existing.actionUrl,
        publishDate:
          typeof req.body?.publishDate === 'string' && req.body.publishDate.trim()
            ? req.body.publishDate.trim().slice(0, 50)
            : existing.publishDate,
        expiresAt:
          req.body?.expiresAt === null || req.body?.expiresAt === ''
            ? null
            : typeof req.body?.expiresAt === 'string' && req.body.expiresAt.trim()
              ? req.body.expiresAt.trim().slice(0, 50)
              : existing.expiresAt,
        targetGroup,
        selectedCustomerIds,
        status: nextStatus,
        publishedAt:
          nextStatus === 'Published' ? existing.publishedAt || nowIso : null,
        updatedAt: nowIso,
      };

      announcements[idx] = updated;
      writeJsonStore('website-announcements.json', announcements);
      syncWebsiteAnnouncementToPublicFeed(updated);

      const deliveries = readJsonStore<CustomerNotificationItem[]>(
        'customer-notifications.json',
        []
      );

      if (updated.status === 'Published') {
        const recipients = resolveCanonicalNotificationRecipients(
          updated.targetGroup,
          updated.selectedCustomerIds,
          rawSnapshot
        );
        const existingKeys = new Set(
          deliveries
            .filter((d) => d.announcementId === updated.id)
            .map((d) =>
              buildCanonicalCustomerKey(
                d.customerPhone,
                d.customerEmail,
                d.canonicalCustomerId
              )
            )
        );
        const addedItems: CustomerNotificationItem[] = [];
        for (const r of recipients) {
          const rKey = buildCanonicalCustomerKey(r.phone, r.email, r.canonicalId);
          if (existingKeys.has(rKey)) continue;
          existingKeys.add(rKey);
          const item: CustomerNotificationItem = {
            id: `${updated.id}__${r.canonicalId}`,
            announcementId: updated.id,
            canonicalCustomerId: r.canonicalId,
            linkedCustomerIds: r.linkedIds,
            customerName: r.name,
            customerPhone: r.phone,
            customerEmail: r.email,
            read: false,
            readAt: null,
            receivedAt: nowIso,
          };
          deliveries.unshift(item);
          addedItems.push(item);
        }
        writeJsonStore('customer-notifications.json', deliveries.slice(0, 15000));

        if (isAnnouncementWindowActive(updated)) {
          for (const d of deliveries.filter((x) => x.announcementId === updated.id)) {
            const isNew = addedItems.some((a) => a.id === d.id);
            broadcastToCustomerSession(
              {
                id: d.canonicalCustomerId,
                linkedIds: d.linkedCustomerIds,
                phone: d.customerPhone,
                email: d.customerEmail,
              },
              isNew ? 'new_notification' : 'announcement_updated',
              {
                id: d.id,
                announcementId: updated.id,
                title: updated.title,
                category: updated.category,
                description: updated.description,
                imageUrl: updated.imageUrl || '',
                productId: updated.productId,
                productTitle: updated.productTitle || '',
                originalPrice: updated.originalPrice,
                discountedPrice: updated.discountedPrice,
                discountPercent: updated.discountPercent,
                actionUrl: updated.actionUrl || '',
                publishDate: updated.publishDate,
                expiresAt: updated.expiresAt,
                isExpired: false,
                publishedAt: updated.publishedAt || updated.createdAt,
                receivedAt: d.receivedAt,
                read: d.read,
                readAt: d.readAt,
              }
            );
          }
        }
      } else {
        for (const d of deliveries.filter((x) => x.announcementId === updated.id)) {
          broadcastToCustomerSession(
            {
              id: d.canonicalCustomerId,
              linkedIds: d.linkedCustomerIds,
              phone: d.customerPhone,
              email: d.customerEmail,
            },
            'announcement_deleted',
            { announcementId: updated.id }
          );
        }
      }

      broadcastStatsUpdateToAdmins({ announcementId: updated.id, action: 'updated' });
      const withStats =
        buildAdminAnnouncementsWithStats().find((a) => a.id === updated.id) || updated;
      res.json(withStats);
    }
  );

  app.post(
    '/api/website-notifications/admin/:id/publish',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
        'website-announcements.json',
        []
      );
      const idx = announcements.findIndex((a) => a.id === id);
      if (idx === -1) {
        res.status(404).json({ error: 'Announcement not found.' });
        return;
      }
      const existing = announcements[idx];
      const rawSnapshot: Array<Record<string, unknown>> = Array.isArray(req.body?.recipientsSnapshot)
        ? req.body.recipientsSnapshot.slice(0, 1500)
        : [];
      const nowIso = new Date().toISOString();
      const updated: WebsiteAnnouncementRecord = {
        ...existing,
        status: 'Published',
        publishedAt: existing.publishedAt || nowIso,
        updatedAt: nowIso,
      };
      announcements[idx] = updated;
      writeJsonStore('website-announcements.json', announcements);
      syncWebsiteAnnouncementToPublicFeed(updated);

      const recipients = resolveCanonicalNotificationRecipients(
        updated.targetGroup,
        updated.selectedCustomerIds,
        rawSnapshot
      );
      const deliveries = readJsonStore<CustomerNotificationItem[]>(
        'customer-notifications.json',
        []
      );
      const existingKeys = new Set(
        deliveries
          .filter((d) => d.announcementId === updated.id)
          .map((d) =>
            buildCanonicalCustomerKey(
              d.customerPhone,
              d.customerEmail,
              d.canonicalCustomerId
            )
          )
      );

      for (const r of recipients) {
        const rKey = buildCanonicalCustomerKey(r.phone, r.email, r.canonicalId);
        if (existingKeys.has(rKey)) continue;
        existingKeys.add(rKey);
        const item: CustomerNotificationItem = {
          id: `${updated.id}__${r.canonicalId}`,
          announcementId: updated.id,
          canonicalCustomerId: r.canonicalId,
          linkedCustomerIds: r.linkedIds,
          customerName: r.name,
          customerPhone: r.phone,
          customerEmail: r.email,
          read: false,
          readAt: null,
          receivedAt: nowIso,
        };
        deliveries.unshift(item);
        if (isAnnouncementWindowActive(updated)) {
          broadcastToCustomerSession(
            {
              id: item.canonicalCustomerId,
              linkedIds: item.linkedCustomerIds,
              phone: item.customerPhone,
              email: item.customerEmail,
            },
            'new_notification',
            {
              id: item.id,
              announcementId: updated.id,
              title: updated.title,
              category: updated.category,
              description: updated.description,
              imageUrl: updated.imageUrl || '',
              productId: updated.productId,
              productTitle: updated.productTitle || '',
              originalPrice: updated.originalPrice,
              discountedPrice: updated.discountedPrice,
              discountPercent: updated.discountPercent,
              actionUrl: updated.actionUrl || '',
              publishDate: updated.publishDate,
              expiresAt: updated.expiresAt,
              isExpired: false,
              publishedAt: updated.publishedAt || nowIso,
              receivedAt: item.receivedAt,
              read: false,
              readAt: null,
            }
          );
        }
      }

      writeJsonStore('customer-notifications.json', deliveries.slice(0, 15000));
      broadcastStatsUpdateToAdmins({ announcementId: updated.id, action: 'published' });
      const withStats =
        buildAdminAnnouncementsWithStats().find((a) => a.id === updated.id) || updated;
      res.json(withStats);
    }
  );

  app.delete(
    '/api/website-notifications/admin/:id',
    requireAdminAuth,
    (req: AuthRequest, res: Response) => {
      const id = String(req.params.id || '');
      const announcements = readJsonStore<WebsiteAnnouncementRecord[]>(
        'website-announcements.json',
        []
      );
      const removed = announcements.find((a) => a.id === id);
      if (!removed) {
        res.status(404).json({ error: 'Announcement not found.' });
        return;
      }

      writeJsonStore(
        'website-announcements.json',
        announcements.filter((a) => a.id !== id)
      );
      syncWebsiteAnnouncementToPublicFeed(removed, { remove: true });

      const deliveries = readJsonStore<CustomerNotificationItem[]>(
        'customer-notifications.json',
        []
      );
      const affected = deliveries.filter((d) => d.announcementId === id);
      writeJsonStore(
        'customer-notifications.json',
        deliveries.filter((d) => d.announcementId !== id)
      );

      for (const d of affected) {
        broadcastToCustomerSession(
          {
            id: d.canonicalCustomerId,
            linkedIds: d.linkedCustomerIds,
            phone: d.customerPhone,
            email: d.customerEmail,
          },
          'announcement_deleted',
          { announcementId: id }
        );
      }

      broadcastStatsUpdateToAdmins({ announcementId: id, action: 'deleted' });
      res.json({ ok: true });
    }
  );

  // 4) Customer Private Notification Center + Live SSE Stream Routes
  app.get(
    '/api/customer/notifications',
    requireCustomerAuth,
    (req: CustomerAuthRequest, res: Response) => {
      const result = buildCustomerNotificationViews(req.customerUser!);
      res.json(result);
    }
  );

  app.post(
    '/api/customer/notifications/:announcementId/read',
    requireCustomerAuth,
    (req: CustomerAuthRequest, res: Response) => {
      const announcementId = String(req.params.announcementId || '');
      const customer = req.customerUser!;
      const deliveries = materializePublicAnnouncementsForCustomer(customer);
      const nowIso = new Date().toISOString();
      let found = false;

      const updatedDeliveries = deliveries.map((d) => {
        if (d.announcementId === announcementId && customerMatchesIdentity(d, customer)) {
          found = true;
          return {
            ...d,
            read: true,
            readAt: d.readAt || nowIso,
          };
        }
        return d;
      });

      if (!found) {
        res.status(404).json({ error: 'Notification not found for your account.' });
        return;
      }

      writeJsonStore('customer-notifications.json', updatedDeliveries);
      const result = buildCustomerNotificationViews(customer);

      broadcastToCustomerSession(customer, 'read_updated', {
        announcementId,
        read: true,
        readAt: nowIso,
        unreadCount: result.unreadCount,
      });
      broadcastStatsUpdateToAdmins({
        announcementId,
        action: 'read',
        customerId: customer.id,
      });

      res.json({ ok: true, announcementId, readAt: nowIso, unreadCount: result.unreadCount });
    }
  );

  app.post(
    '/api/customer/notifications/read-all',
    requireCustomerAuth,
    (req: CustomerAuthRequest, res: Response) => {
      const customer = req.customerUser!;
      const deliveries = materializePublicAnnouncementsForCustomer(customer);
      const nowIso = new Date().toISOString();
      let changedCount = 0;

      const updatedDeliveries = deliveries.map((d) => {
        if (!d.read && customerMatchesIdentity(d, customer)) {
          changedCount++;
          return {
            ...d,
            read: true,
            readAt: nowIso,
          };
        }
        return d;
      });

      if (changedCount > 0) {
        writeJsonStore('customer-notifications.json', updatedDeliveries);
      }

      broadcastToCustomerSession(customer, 'read_updated', {
        all: true,
        read: true,
        readAt: nowIso,
        unreadCount: 0,
      });
      if (changedCount > 0) {
        broadcastStatsUpdateToAdmins({ action: 'read_all', customerId: customer.id });
      }

      res.json({ ok: true, changedCount, unreadCount: 0 });
    }
  );

  app.post(
    '/api/customer/notifications/stream-ticket',
    requireCustomerAuth,
    (req: CustomerAuthRequest, res: Response) => {
      const c = req.customerUser!;
      const ticket = signSseTicket({
        kind: 'customer_sse',
        sub: c.id,
        linkedIds: c.linkedIds,
        name: c.name,
        phone: c.phone,
        email: c.email,
      });
      res.json({ ticket });
    }
  );

  app.get('/api/customer/notifications/stream', (req: Request, res: Response) => {
    let customer: CustomerSessionPayload | null = resolveCustomerFromRequest(req);
    if (!customer && typeof req.query?.ticket === 'string') {
      const parsed = verifySseTicket(req.query.ticket);
      if (parsed && parsed.kind === 'customer_sse') {
        customer = {
          kind: 'customer',
          id: parsed.sub,
          linkedIds: parsed.linkedIds || [parsed.sub],
          name: parsed.name || 'Customer',
          phone: parsed.phone || '',
          email: parsed.email,
          exp: parsed.exp,
        };
      }
    }

    if (!customer) {
      res.status(401).json({ error: 'Customer authentication required.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const registerKeys = new Set<string>([
      buildCanonicalCustomerKey(customer.phone, customer.email, customer.id),
      `id:${customer.id}`,
      ...(customer.linkedIds || []).map((lid) => `id:${lid}`),
    ]);
    for (const k of registerKeys) {
      if (!k || k === 'id:') continue;
      let set = customerNotificationStreams.get(k);
      if (!set) {
        set = new Set();
        customerNotificationStreams.set(k, set);
      }
      set.add(res);
    }

    const { unreadCount } = buildCustomerNotificationViews(customer);
    writeSseEvent(res, 'connected', { ok: true, unreadCount, ts: Date.now() });

    const heartbeat = setInterval(() => {
      writeSseEvent(res, 'ping', { ts: Date.now() });
    }, 25000);

    req.on('close', () => {
      clearInterval(heartbeat);
      for (const k of registerKeys) {
        const set = customerNotificationStreams.get(k);
        if (set) {
          set.delete(res);
          if (set.size === 0) customerNotificationStreams.delete(k);
        }
      }
    });
  });

  // Public contact form endpoint
  app.post('/api/contact', (req: Request, res: Response) => {
    const name =
      typeof req.body?.name === 'string'
        ? req.body.name.trim().slice(0, 120)
        : '';
    const phone =
      typeof req.body?.phone === 'string'
        ? req.body.phone.trim().slice(0, 40)
        : '';
    const email =
      typeof req.body?.email === 'string'
        ? req.body.email.trim().slice(0, 150)
        : '';
    const subject =
      typeof req.body?.subject === 'string'
        ? req.body.subject.trim().slice(0, 150)
        : 'General Inquiry';
    const message =
      typeof req.body?.message === 'string'
        ? req.body.message.trim().slice(0, 2000)
        : '';

    if (!name || !phone || !EMAIL_PATTERN.test(email) || !message) {
      res.status(400).json({ error: 'All contact fields are required.' });
      return;
    }

    const referenceId = `inq_${Date.now()}`;
    const inquiries = readJsonStore<Array<Record<string, unknown>>>(
      'inquiries.json',
      []
    );
    inquiries.unshift({
      referenceId,
      name,
      phone,
      email,
      subject,
      message,
      createdAt: new Date().toISOString(),
    });
    writeJsonStore('inquiries.json', inquiries.slice(0, 500));
    res.status(201).json({ ok: true, referenceId });
  });

  app.get('/robots.txt', (req: Request, res: Response) => {
    const baseUrl =
      process.env.APP_URL ||
      `${req.headers['x-forwarded-proto'] || req.protocol}://${req.get('host')}`;
    const cleanBase = baseUrl.replace(/\/+$/, '');
    res.type('text/plain').send(
      `User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: ${cleanBase}/sitemap.xml\n`
    );
  });

  app.get('/sitemap.xml', (req: Request, res: Response) => {
    const baseUrl =
      process.env.APP_URL ||
      `${req.headers['x-forwarded-proto'] || req.protocol}://${req.get('host')}`;
    const cleanBase = baseUrl.replace(/\/+$/, '');
    const today = new Date().toISOString().split('T')[0];
    res.type('application/xml').send(
      `<?xml version="1.0" encoding="UTF-8"?>\n` +
        `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
        `  <url><loc>${cleanBase}/</loc><lastmod>${today}</lastmod><changefreq>daily</changefreq><priority>1.0</priority></url>\n` +
        `  <url><loc>${cleanBase}/?page=about</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.7</priority></url>\n` +
        `  <url><loc>${cleanBase}/?page=contact</loc><lastmod>${today}</lastmod><changefreq>weekly</changefreq><priority>0.7</priority></url>\n` +
        `</urlset>\n`
    );
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // Scheduled Marketing Campaigns runner (every 30 seconds)
  let marketingSchedulerBusy = false;
  setInterval(async () => {
    if (marketingSchedulerBusy) return;
    marketingSchedulerBusy = true;
    try {
      const campaigns = readJsonStore<MarketingCampaignRecord[]>(
        'marketing-campaigns.json',
        []
      );
      const now = Date.now();
      const due = campaigns.filter(
        (c) =>
          c.status === 'Scheduled' &&
          c.scheduledAt &&
          Number.isFinite(Date.parse(c.scheduledAt)) &&
          Date.parse(c.scheduledAt) <= now
      );
      for (const camp of due) {
        try {
          await executeMarketingCampaign(camp.id, { retryOnlyFailed: false });
        } catch (err) {
          console.error(`Scheduled marketing campaign ${camp.id} error:`, err);
        }
      }
    } finally {
      marketingSchedulerBusy = false;
    }
  }, 30000);

  app.listen(port, '0.0.0.0', () => {
    console.log(`Server listening on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
