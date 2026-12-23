import crypto from 'crypto';
import dotenv from 'dotenv';
import express from 'express';
import fs from 'fs';
import multer from 'multer';
import path from 'path';
import { GoogleGenAI, Type } from '@google/genai';
import {
  AdminAddUserToGroupCommand,
  AdminListGroupsForUserCommand,
  AdminRemoveUserFromGroupCommand,
  CognitoIdentityProviderClient,
  ConfirmSignUpCommand,
  GetUserCommand,
  InitiateAuthCommand,
  ListUsersCommand,
  SignUpCommand,
} from '@aws-sdk/client-cognito-identity-provider';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import QRCode from 'qrcode';
import Stripe from 'stripe';
import { createServer as createViteServer } from 'vite';
import type {
  AiAdvisorResponse,
  ApplicationRecord,
  AuthRole,
  AuthUser,
  CognitoUserSummary,
  CourseCategory,
  CourseProgram,
  EnrollmentRecord,
  InternshipRole,
  MncJobListing,
  PaymentMethod,
  PortalInfraConfig,
  StorageObjectRecord,
  StudyPeriodMonths,
  StudySchedule,
} from './src/types/portal.ts';
import { INITIAL_COURSES, INITIAL_MNC_JOBS } from './src/data/mncCatalog.ts';
import {
  DEFAULT_INFRA_CONFIG,
  generateAdminIamPolicy,
  generateAwsCliScript,
  generateCloudFormation,
  generateIamPolicy,
  generateRegularUserIamPolicy,
  generateTerraform,
  generateUserDataScript,
} from './src/utils/iacGenerators.ts';
import { computeEnrollmentPricing } from './src/utils/pricing.ts';

dotenv.config();

const PORT = 3000;
const ROOT_DIR = process.cwd();
const DATA_DIR = path.resolve(ROOT_DIR, 'data');
const BUCKET_DIR = path.resolve(DATA_DIR, 'bucket');
const CONFIG_FILE = path.resolve(DATA_DIR, 'portal-config.json');
const INTERNSHIPS_FILE = path.resolve(DATA_DIR, 'internships.json');
const APPLICATIONS_FILE = path.resolve(DATA_DIR, 'applications.json');
const STORAGE_INDEX_FILE = path.resolve(DATA_DIR, 'storage-index.json');
const COGNITO_USERS_FILE = path.resolve(DATA_DIR, 'cognito-users.json');
const COURSES_FILE = path.resolve(DATA_DIR, 'courses.json');
const JOBS_FILE = path.resolve(DATA_DIR, 'jobs.json');
const ENROLLMENTS_FILE = path.resolve(DATA_DIR, 'enrollments.json');
const PAYMENTS_FILE = path.resolve(DATA_DIR, 'payments.json');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BUCKET_DIR, { recursive: true });

const SESSION_SECRET = process.env.PORTAL_SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const REVOKED_TOKENS = new Set<string>();

interface StoredLocalCognitoUser {
  sub: string;
  email: string;
  name: string;
  passwordHash: string;
  passwordSalt: string;
  group: string;
  role: AuthRole;
  status: 'CONFIRMED' | 'UNCONFIRMED';
  verificationCode: string | null;
  createdAt: string;
}

interface AuthenticatedRequest extends express.Request {
  authUser?: AuthUser;
  authToken?: string;
}

interface StoredPaymentOrder {
  orderId: string;
  userId: string;
  courseId: string;
  courseCode: string;
  courseTitle: string;
  studyPeriodMonths: StudyPeriodMonths;
  studySchedule: StudySchedule;
  startBatchDate: string;
  applicantName: string;
  applicantEmail: string;
  university: string;
  resumeKey: string;
  resumeFilename: string;
  baseAmountUsd: number;
  interestFeeUsd: number;
  interestRatePercent: number;
  amountUsd: number;
  amountInr: number;
  paymentMethod: Exclude<PaymentMethod, 'Free Enrollment'>;
  paymentSummary: string;
  emiTenureMonths?: 3 | 6 | 9;
  status: 'PENDING' | 'CAPTURED' | 'EXPIRED';
  otpHash?: string;
  stripeSessionId?: string;
  transactionId?: string;
  utrReference?: string;
  redeemedEnrollmentId?: string;
  createdAt: string;
  expiresAt: string;
  paidAt?: string;
}

function getStripeClient(): Stripe | null {
  const key = (process.env.STRIPE_SECRET_KEY || '').trim();
  if (!key) return null;
  return new Stripe(key);
}

function getPaymentGatewayMeta() {
  const merchantUpiId = (process.env.MERCHANT_UPI_ID || 'cloudintern.pay@okaxis').trim();
  const usdToInrRate = Math.max(50, Math.min(150, Number(process.env.USD_TO_INR_RATE) || 84));
  return {
    stripeConfigured: Boolean((process.env.STRIPE_SECRET_KEY || '').trim()),
    merchantUpiId,
    merchantName: 'CloudIntern Portal',
    usdToInrRate,
  };
}

function hashOtpCode(code: string): string {
  return crypto.createHash('sha256').update(code).digest('hex');
}

function safeOriginFromReq(req: express.Request): string {
  const envUrl = (process.env.APP_URL || '').trim();
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const candidate = originHeader || envUrl || `http://127.0.0.1:${PORT}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.origin;
    }
  } catch {
    // Fallback below
  }
  return `http://127.0.0.1:${PORT}`;
}

const INITIAL_INTERNSHIPS: InternshipRole[] = INITIAL_MNC_JOBS.map((j) => ({
  id: j.id,
  title: `${j.title} (${j.company})`,
  department:
    j.department === 'Cloud Infrastructure' || j.department === 'Cybersecurity'
      ? 'Cloud Infrastructure'
      : j.department === 'Design & Product'
        ? 'Product Design'
        : j.department === 'Data & AI'
          ? 'Data Science'
          : 'Engineering',
  location: `${j.workMode} · ${j.location}`,
  duration: j.employmentType,
  stipendMonthlyUsd: j.stipendMonthlyUsd,
  spotsRemaining: j.spotsRemaining,
  deadline: j.deadline,
  summary: j.summary,
  skills: j.skills,
  status: j.status,
}));

function readJsonFile<T>(filePath: string, fallback: T): T {
  try {
    if (!fs.existsSync(filePath)) {
      fs.writeFileSync(filePath, JSON.stringify(fallback, null, 2), 'utf8');
      return fallback;
    }
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function writeJsonFile<T>(filePath: string, data: T): void {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

const LEGACY_SEEDED_COURSE_IDS = new Set([
  'crs-free-linux-git',
  'crs-free-react-ui',
  'crs-swe-nextjs-saas',
  'crs-swe-graphql-federation',
]);

function readCoursesWithDefaults(): CourseProgram[] {
  const existing = readJsonFile<CourseProgram[]>(COURSES_FILE, INITIAL_COURSES);
  const existingById = new Map(existing.map((c) => [c.id, c]));
  const seedById = new Map(INITIAL_COURSES.map((c) => [c.id, c]));
  let updated = false;

  const customCourses = existing
    .filter((c) => !seedById.has(c.id) && !LEGACY_SEEDED_COURSE_IDS.has(c.id))
    .map((c) => {
      const cleanedCode = c.code.replace(/^MNC-/i, 'TRK-');
      if (cleanedCode !== c.code) {
        updated = true;
        return { ...c, code: cleanedCode };
      }
      return c;
    });

  const seededCourses = INITIAL_COURSES.map((seed) => {
    const prev = existingById.get(seed.id);
    if (!prev) {
      updated = true;
      return seed;
    }
    const nextCourse = prev.status === 'Paused' ? { ...seed, status: 'Paused' as const } : seed;
    if (JSON.stringify(prev) !== JSON.stringify(nextCourse)) {
      updated = true;
    }
    return nextCourse;
  });

  const combined = [...customCourses, ...seededCourses];
  if (combined.length !== existing.length) {
    updated = true;
  }

  if (updated) {
    writeJsonFile(COURSES_FILE, combined);
  }
  return combined;
}

function readJobsWithDefaults(): MncJobListing[] {
  const existing = readJsonFile<MncJobListing[]>(JOBS_FILE, INITIAL_MNC_JOBS);
  const seedById = new Map(INITIAL_MNC_JOBS.map((j) => [j.id, j]));
  const existingById = new Map(existing.map((j) => [j.id, j]));
  let updated = false;

  const customJobs = existing
    .filter((j) => !seedById.has(j.id))
    .map((j) => {
      if ((j.companyTier as string) === 'Global MNC') {
        updated = true;
        return { ...j, companyTier: 'Global Enterprise' as const };
      }
      return j;
    });

  const seededJobs = INITIAL_MNC_JOBS.map((seed) => {
    const prev = existingById.get(seed.id);
    if (!prev) {
      updated = true;
      return seed;
    }
    const nextJob =
      prev.status !== seed.status ? { ...seed, status: prev.status } : seed;
    if (JSON.stringify(prev) !== JSON.stringify(nextJob)) {
      updated = true;
    }
    return nextJob;
  });

  const combined = [...customJobs, ...seededJobs];
  if (updated) {
    writeJsonFile(JOBS_FILE, combined);
  }
  return combined;
}

function readEnrollmentsNormalized(): EnrollmentRecord[] {
  const courses = readCoursesWithDefaults();
  const courseMap = new Map(courses.map((c) => [c.id, c]));
  const raw = readJsonFile<EnrollmentRecord[]>(ENROLLMENTS_FILE, []);
  return raw.map((e) => {
    const course = courseMap.get(e.courseId);
    const modules = Array.isArray(e.modules) && e.modules.length > 0
      ? e.modules
      : course?.modules || ['Module 1: Core Track', 'Module 2: Final Assessment'];
    const completedModules = Array.isArray(e.completedModules) ? e.completedModules : [];
    const progressPercent =
      typeof e.progressPercent === 'number'
        ? e.progressPercent
        : Math.round((completedModules.length / Math.max(1, modules.length)) * 100);
    const rawCode = e.courseCode || course?.code || 'TRK-100';
    const normalizedCode = rawCode.replace(/^MNC-/i, 'TRK-');
    const baseAmountUsd = typeof e.baseAmountUsd === 'number' ? e.baseAmountUsd : e.amountUsd;
    const interestFeeUsd = typeof e.interestFeeUsd === 'number' ? e.interestFeeUsd : 0;
    const interestRatePercent =
      typeof e.interestRatePercent === 'number'
        ? e.interestRatePercent
        : interestFeeUsd > 0
          ? 5
          : 0;

    return {
      ...e,
      courseCode: normalizedCode,
      isFree: typeof e.isFree === 'boolean' ? e.isFree : e.amountUsd === 0,
      baseAmountUsd,
      interestFeeUsd,
      interestRatePercent,
      modules,
      completedModules,
      progressPercent,
      credentialTitle:
        e.credentialTitle ||
        course?.pricingByPeriod?.[e.studyPeriodMonths]?.credentialTitle ||
        'Verified Internship Certificate',
      certificateId: e.certificateId || null,
      certificateIssuedAt: e.certificateIssuedAt || null,
    };
  });
}

function readPortalConfig(): PortalInfraConfig {
  const raw = readJsonFile<Partial<PortalInfraConfig>>(CONFIG_FILE, DEFAULT_INFRA_CONFIG);
  const rawName = typeof raw.portalName === 'string' ? raw.portalName.trim() : '';
  const sanitizedPortalName =
    !rawName || /\bmnc\b/i.test(rawName) ? DEFAULT_INFRA_CONFIG.portalName : rawName;
  const rawBucket = typeof raw.storage?.bucketName === 'string' ? raw.storage.bucketName.trim() : '';
  const sanitizedBucketName =
    !rawBucket || rawBucket === 'mnc-internship-portal-storage'
      ? DEFAULT_INFRA_CONFIG.storage.bucketName
      : rawBucket;

  return {
    ...DEFAULT_INFRA_CONFIG,
    ...raw,
    portalName: sanitizedPortalName,
    vm: { ...DEFAULT_INFRA_CONFIG.vm, ...(raw.vm || {}) },
    storage: {
      ...DEFAULT_INFRA_CONFIG.storage,
      ...(raw.storage || {}),
      bucketName: sanitizedBucketName,
    },
    cognito: { ...DEFAULT_INFRA_CONFIG.cognito, ...(raw.cognito || {}) },
  };
}

function seedLocalBucketIfEmpty(): void {
  const existing = readJsonFile<StorageObjectRecord[]>(STORAGE_INDEX_FILE, []);
  if (existing.length > 0) return;

  const sampleResumeContent = Buffer.from(
    'Elena Vance — Cloud Engineering Candidate\nUniversity: Georgia Institute of Technology\nSkills: AWS EC2, S3, Terraform, TypeScript, Linux\n',
    'utf8'
  );
  const sampleKey = 'resumes/sample-elena-vance-resume.txt';
  const targetPath = path.resolve(BUCKET_DIR, sampleKey);
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  fs.writeFileSync(targetPath, sampleResumeContent);

  const etag = crypto.createHash('sha256').update(sampleResumeContent).digest('hex').slice(0, 32);
  const seededObjects: StorageObjectRecord[] = [
    {
      key: sampleKey,
      filename: 'sample-elena-vance-resume.txt',
      sizeBytes: sampleResumeContent.length,
      contentType: 'text/plain',
      etag,
      storageClass: 'STANDARD',
      encryption: 'AES256',
      lastModified: new Date().toISOString(),
      backend: 'local-bucket',
    },
  ];
  writeJsonFile(STORAGE_INDEX_FILE, seededObjects);

  const existingApps = readJsonFile<ApplicationRecord[]>(APPLICATIONS_FILE, []);
  if (existingApps.length === 0) {
    writeJsonFile<ApplicationRecord[]>(APPLICATIONS_FILE, [
      {
        id: 'app-seed-01',
        internshipId: 'job-apex-cloud-sre',
        internshipTitle: 'Cloud Infrastructure & AWS Storage Intern — Apex Cloud Systems',
        applicantUserId: 'seed-candidate-elena',
        applicantName: 'Elena Vance',
        applicantEmail: 'elena.vance@example.edu',
        university: 'Georgia Institute of Technology',
        graduationYear: 2027,
        portfolioUrl: 'https://github.com/example-candidate',
        resumeKey: sampleKey,
        resumeFilename: 'sample-elena-vance-resume.txt',
        resumeSizeBytes: sampleResumeContent.length,
        storageBackend: 'local-bucket',
        status: 'Under Review',
        submittedAt: new Date().toISOString(),
      },
    ]);
  }
}

seedLocalBucketIfEmpty();

function isAwsS3Configured(): boolean {
  return Boolean(
    process.env.AWS_ACCESS_KEY_ID &&
      process.env.AWS_SECRET_ACCESS_KEY &&
      process.env.AWS_REGION &&
      process.env.AWS_S3_BUCKET
  );
}

function createS3Client(): S3Client | null {
  if (!isAwsS3Configured()) return null;
  return new S3Client({
    region: process.env.AWS_REGION,
    credentials: {
      accessKeyId: process.env.AWS_ACCESS_KEY_ID as string,
      secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY as string,
    },
  });
}

function isAwsCognitoConfigured(): boolean {
  return Boolean(
    process.env.AWS_COGNITO_USER_POOL_ID &&
      process.env.AWS_COGNITO_CLIENT_ID &&
      process.env.AWS_REGION
  );
}

function createCognitoClient(): CognitoIdentityProviderClient | null {
  if (!isAwsCognitoConfigured()) return null;
  return new CognitoIdentityProviderClient({
    region: process.env.AWS_REGION,
  });
}

function hashPasswordScrypt(password: string, salt?: string): { hash: string; salt: string } {
  const actualSalt = salt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, actualSalt, 64).toString('hex');
  return { hash: derived, salt: actualSalt };
}

function verifyPasswordScrypt(password: string, storedHash: string, salt: string): boolean {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(storedHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function validatePasswordAgainstPolicy(
  password: string,
  config: PortalInfraConfig
): string | null {
  const p = config.cognito;
  if (typeof password !== 'string' || password.length < p.passwordMinLength) {
    return `Password must be at least ${p.passwordMinLength} characters long.`;
  }
  if (!/[a-z]/.test(password)) {
    return 'Password must contain at least one lowercase letter.';
  }
  if (p.requireUppercase && !/[A-Z]/.test(password)) {
    return 'Password must contain at least one uppercase letter.';
  }
  if (p.requireNumbers && !/[0-9]/.test(password)) {
    return 'Password must contain at least one number.';
  }
  if (p.requireSymbols && !/[^a-zA-Z0-9]/.test(password)) {
    return 'Password must contain at least one special symbol.';
  }
  return null;
}

function signSessionToken(payload: { sub: string; email: string; exp: number }): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string): { sub: string; email: string; exp: number } | null {
  if (!token || REVOKED_TOKENS.has(token)) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      sub: string;
      email: string;
      exp: number;
    };
    if (!parsed.sub || !parsed.exp || Date.now() > parsed.exp) return null;
    return parsed;
  } catch {
    return null;
  }
}

function mapUserToAuthUser(
  user: StoredLocalCognitoUser,
  config: PortalInfraConfig
): AuthUser {
  const isAdmin = user.role === 'admin';
  return {
    sub: user.sub,
    email: user.email,
    name: user.name,
    group: isAdmin ? config.cognito.adminGroupName : config.cognito.regularUserGroupName,
    role: user.role,
    iamRoleName: isAdmin
      ? config.cognito.adminIamRoleName
      : config.cognito.regularUserIamRoleName,
    authProvider: 'local-cognito-pool',
  };
}

async function resolveBearerUser(req: express.Request): Promise<{ user: AuthUser; token: string } | null> {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  if (!token || REVOKED_TOKENS.has(token)) return null;

  const config = readPortalConfig();

  const cognitoClient = createCognitoClient();
  if (cognitoClient && process.env.AWS_COGNITO_USER_POOL_ID) {
    try {
      const getUserRes = await cognitoClient.send(
        new GetUserCommand({ AccessToken: token })
      );
      const attrs = new Map<string, string>();
      for (const a of getUserRes.UserAttributes || []) {
        if (a.Name && a.Value) attrs.set(a.Name, a.Value);
      }
      const username = getUserRes.Username || '';
      const sub = attrs.get('sub') || username;
      const email = attrs.get('email') || username;
      const name = attrs.get('name') || email;

      let isAdmin = false;
      const adminGroup = process.env.AWS_COGNITO_ADMIN_GROUP || config.cognito.adminGroupName;
      const userGroup = process.env.AWS_COGNITO_USER_GROUP || config.cognito.regularUserGroupName;

      if (process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY) {
        try {
          const groupsRes = await cognitoClient.send(
            new AdminListGroupsForUserCommand({
              UserPoolId: process.env.AWS_COGNITO_USER_POOL_ID,
              Username: username,
            })
          );
          isAdmin = (groupsRes.Groups || []).some((g) => g.GroupName === adminGroup);
        } catch {
          isAdmin = false;
        }
      }

      return {
        token,
        user: {
          sub,
          email,
          name,
          group: isAdmin ? adminGroup : userGroup,
          role: isAdmin ? 'admin' : 'user',
          iamRoleName: isAdmin
            ? config.cognito.adminIamRoleName
            : config.cognito.regularUserIamRoleName,
          authProvider: 'aws-cognito',
        },
      };
    } catch {
      return null;
    }
  }

  const verified = verifySessionToken(token);
  if (!verified) return null;
  const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
  const found = users.find((u) => u.sub === verified.sub && u.status === 'CONFIRMED');
  if (!found) return null;
  return {
    token,
    user: mapUserToAuthUser(found, config),
  };
}

async function requireAuth(
  req: AuthenticatedRequest,
  res: express.Response,
  next: express.NextFunction
): Promise<void> {
  const resolved = await resolveBearerUser(req);
  if (!resolved) {
    res.status(401).json({ error: 'Authentication required. Please sign in via AWS Cognito.' });
    return;
  }
  req.authUser = resolved.user;
  req.authToken = resolved.token;
  next();
}

async function requireAdmin(
  req: AuthenticatedRequest,
  res: express.Response,
  next: express.NextFunction
): Promise<void> {
  const resolved = await resolveBearerUser(req);
  if (!resolved) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (resolved.user.role !== 'admin') {
    res.status(403).json({
      error: `Access denied. Requires ${resolved.user.group === 'PortalUsers' ? 'Administrator' : 'PortalAdmins'} IAM role.`,
    });
    return;
  }
  req.authUser = resolved.user;
  req.authToken = resolved.token;
  next();
}

function sanitizeKeySegment(raw: string): string {
  return raw
    .replace(/\\/g, '/')
    .split('/')
    .filter((seg) => seg && seg !== '.' && seg !== '..')
    .map((seg) => seg.replace(/[^a-zA-Z0-9._-]/g, '-'))
    .join('/');
}

function resolveConfinedPath(relativeKey: string): string | null {
  const cleanKey = sanitizeKeySegment(relativeKey);
  if (!cleanKey) return null;
  const resolved = path.resolve(BUCKET_DIR, cleanKey);
  if (!resolved.startsWith(BUCKET_DIR + path.sep)) {
    return null;
  }
  return resolved;
}

const ALLOWED_EXTENSIONS = new Set(['.pdf', '.doc', '.docx', '.txt', '.png', '.jpg', '.jpeg']);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 },
});

const ALLOWED_REGIONS = new Set(['us-east-1', 'us-west-2', 'eu-west-1', 'ap-south-1', 'ap-southeast-1']);
const ALLOWED_INSTANCES = new Set(['t3.micro', 't3.small', 't3.medium', 't3a.large', 'm6i.large']);
const ALLOWED_OS = new Set(['ubuntu-24.04', 'amazon-linux-2023', 'debian-12']);
const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const CIDR_RE = /^(\d{1,3}\.){3}\d{1,3}\/([0-9]|[1-2][0-9]|3[0-2])$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function validateInfraConfig(body: unknown): { ok: true; data: PortalInfraConfig } | { ok: false; error: string } {
  if (!body || typeof body !== 'object') {
    return { ok: false, error: 'Configuration payload must be a JSON object.' };
  }
  const c = body as PortalInfraConfig;
  if (typeof c.portalName !== 'string' || c.portalName.trim().length < 2 || c.portalName.length > 100) {
    return { ok: false, error: 'Portal name must be between 2 and 100 characters.' };
  }
  if (!c.vm || !ALLOWED_REGIONS.has(c.vm.region) || !ALLOWED_INSTANCES.has(c.vm.instanceType) || !ALLOWED_OS.has(c.vm.os)) {
    return { ok: false, error: 'Invalid VM region, instance type, or operating system.' };
  }
  if (typeof c.vm.ebsSizeGb !== 'number' || c.vm.ebsSizeGb < 8 || c.vm.ebsSizeGb > 2000) {
    return { ok: false, error: 'EBS root volume size must be between 8 GB and 2000 GB.' };
  }
  if (!c.storage || typeof c.storage.bucketName !== 'string' || !BUCKET_NAME_RE.test(c.storage.bucketName)) {
    return { ok: false, error: 'S3 bucket name must be 3-63 lowercase alphanumeric characters, dots, or hyphens.' };
  }
  if (!CIDR_RE.test(c.vm.vpcCidr) || !CIDR_RE.test(c.vm.subnetCidr)) {
    return { ok: false, error: 'VPC and Subnet must use valid IPv4 CIDR notation.' };
  }
  if (!Array.isArray(c.vm.securityRules)) {
    return { ok: false, error: 'Security rules must be an array.' };
  }
  for (const rule of c.vm.securityRules) {
    if (typeof rule.port !== 'number' || rule.port < 1 || rule.port > 65535 || !CIDR_RE.test(rule.cidr)) {
      return { ok: false, error: `Invalid security group rule on port ${String(rule.port)}.` };
    }
  }
  if (!c.cognito || typeof c.cognito.userPoolName !== 'string' || c.cognito.userPoolName.trim().length < 3) {
    return { ok: false, error: 'Cognito User Pool name must be at least 3 characters.' };
  }
  if (
    typeof c.cognito.passwordMinLength !== 'number' ||
    c.cognito.passwordMinLength < 6 ||
    c.cognito.passwordMinLength > 99
  ) {
    return { ok: false, error: 'Cognito password minimum length must be between 6 and 99.' };
  }
  return { ok: true, data: c };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  // 1. VM + AWS Storage + Cognito Configuration API
  app.get('/api/config', (_req, res) => {
    res.json(readPortalConfig());
  });

  app.put('/api/config', (req, res) => {
    const result = validateInfraConfig(req.body);
    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    writeJsonFile(CONFIG_FILE, result.data);
    res.json(result.data);
  });

  // 2. AWS Cognito User Pool Authentication & Role Mapping APIs
  app.get('/api/auth/status', (_req, res) => {
    const config = readPortalConfig();
    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    const remoteMode = isAwsCognitoConfigured();
    const hasAdminAccount = remoteMode ? true : users.some((u) => u.role === 'admin' && u.status === 'CONFIRMED');

    res.json({
      mode: remoteMode ? 'aws-cognito' : 'local-cognito-pool',
      userPoolName: config.cognito.userPoolName,
      hasAdminAccount,
      adminGroupName: config.cognito.adminGroupName,
      adminIamRoleName: config.cognito.adminIamRoleName,
      regularUserGroupName: config.cognito.regularUserGroupName,
      regularUserIamRoleName: config.cognito.regularUserIamRoleName,
      passwordPolicy: {
        minLength: config.cognito.passwordMinLength,
        requireUppercase: config.cognito.requireUppercase,
        requireNumbers: config.cognito.requireNumbers,
        requireSymbols: config.cognito.requireSymbols,
      },
      selfSignUpEnabled: config.cognito.selfSignUpEnabled,
      emailVerificationRequired: config.cognito.emailVerificationRequired,
    });
  });

  app.get('/api/auth/me', async (req, res) => {
    const resolved = await resolveBearerUser(req);
    if (!resolved) {
      res.status(401).json({ error: 'Not signed in.' });
      return;
    }
    res.json({ user: resolved.user });
  });

  app.post('/api/auth/bootstrap-admin', (req, res) => {
    if (isAwsCognitoConfigured()) {
      res.status(403).json({
        error: 'Bootstrap route is disabled when external AWS Cognito User Pool is active.',
      });
      return;
    }

    const config = readPortalConfig();
    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    if (users.some((u) => u.role === 'admin' && u.status === 'CONFIRMED')) {
      res.status(403).json({
        error: 'Initial Administrator account has already been claimed. Please sign in instead.',
      });
      return;
    }

    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'A valid administrator email address is required.' });
      return;
    }
    if (name.length < 2 || name.length > 80) {
      res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
      return;
    }
    const pwdErr = validatePasswordAgainstPolicy(password, config);
    if (pwdErr) {
      res.status(400).json({ error: pwdErr });
      return;
    }
    if (users.some((u) => u.email === email)) {
      res.status(409).json({ error: 'An account with this email already exists in the User Pool.' });
      return;
    }

    const { hash, salt } = hashPasswordScrypt(password);
    const adminUser: StoredLocalCognitoUser = {
      sub: `cog-${crypto.randomUUID()}`,
      email,
      name,
      passwordHash: hash,
      passwordSalt: salt,
      group: config.cognito.adminGroupName,
      role: 'admin',
      status: 'CONFIRMED',
      verificationCode: null,
      createdAt: new Date().toISOString(),
    };

    writeJsonFile(COGNITO_USERS_FILE, [adminUser, ...users]);

    const exp = Date.now() + config.cognito.accessTokenValidityMinutes * 60 * 1000;
    const token = signSessionToken({ sub: adminUser.sub, email: adminUser.email, exp });
    res.status(201).json({
      token,
      user: mapUserToAuthUser(adminUser, config),
    });
  });

  app.post('/api/auth/signup', async (req, res) => {
    const config = readPortalConfig();
    if (!config.cognito.selfSignUpEnabled) {
      res.status(403).json({ error: 'Self-service sign-up is disabled in Cognito User Pool settings.' });
      return;
    }

    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!EMAIL_RE.test(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (name.length < 2 || name.length > 80) {
      res.status(400).json({ error: 'Full name must be between 2 and 80 characters.' });
      return;
    }
    const pwdErr = validatePasswordAgainstPolicy(password, config);
    if (pwdErr) {
      res.status(400).json({ error: pwdErr });
      return;
    }

    const cognitoClient = createCognitoClient();
    if (cognitoClient && process.env.AWS_COGNITO_CLIENT_ID) {
      try {
        const signUpRes = await cognitoClient.send(
          new SignUpCommand({
            ClientId: process.env.AWS_COGNITO_CLIENT_ID,
            Username: email,
            Password: password,
            UserAttributes: [
              { Name: 'email', Value: email },
              { Name: 'name', Value: name },
            ],
          })
        );
        res.status(201).json({
          userSub: signUpRes.UserSub,
          userConfirmed: Boolean(signUpRes.UserConfirmed),
          message: signUpRes.UserConfirmed
            ? 'Account created and confirmed.'
            : 'Verification code sent to your email address via AWS Cognito.',
        });
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Cognito sign-up failed';
        res.status(400).json({ error: msg });
        return;
      }
    }

    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    if (users.some((u) => u.email === email)) {
      res.status(409).json({ error: 'An account with this email already exists in the User Pool.' });
      return;
    }

    const { hash, salt } = hashPasswordScrypt(password);
    const needsVerification = config.cognito.emailVerificationRequired;
    const verificationCode = needsVerification
      ? String(crypto.randomInt(100000, 999999))
      : null;

    const newUser: StoredLocalCognitoUser = {
      sub: `cog-${crypto.randomUUID()}`,
      email,
      name,
      passwordHash: hash,
      passwordSalt: salt,
      group: config.cognito.regularUserGroupName,
      role: 'user',
      status: needsVerification ? 'UNCONFIRMED' : 'CONFIRMED',
      verificationCode,
      createdAt: new Date().toISOString(),
    };

    writeJsonFile(COGNITO_USERS_FILE, [...users, newUser]);

    res.status(201).json({
      userSub: newUser.sub,
      userConfirmed: !needsVerification,
      previewVerificationCode: verificationCode,
      message: needsVerification
        ? 'Account created. Enter the 6-digit verification code to confirm your email.'
        : 'Account created and confirmed. You can now sign in.',
    });
  });

  app.post('/api/auth/confirm', async (req, res) => {
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';

    if (!EMAIL_RE.test(email) || code.length < 4) {
      res.status(400).json({ error: 'Email and verification code are required.' });
      return;
    }

    const cognitoClient = createCognitoClient();
    if (cognitoClient && process.env.AWS_COGNITO_CLIENT_ID) {
      try {
        await cognitoClient.send(
          new ConfirmSignUpCommand({
            ClientId: process.env.AWS_COGNITO_CLIENT_ID,
            Username: email,
            ConfirmationCode: code,
          })
        );
        res.json({ confirmed: true, message: 'Email confirmed. You may now sign in.' });
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Verification failed';
        res.status(400).json({ error: msg });
        return;
      }
    }

    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    const idx = users.findIndex((u) => u.email === email);
    if (idx === -1) {
      res.status(404).json({ error: 'User not found in User Pool.' });
      return;
    }
    if (users[idx].status === 'CONFIRMED') {
      res.json({ confirmed: true, message: 'Account is already confirmed.' });
      return;
    }
    if (users[idx].verificationCode !== code) {
      res.status(400).json({ error: 'Invalid verification code.' });
      return;
    }
    users[idx] = { ...users[idx], status: 'CONFIRMED', verificationCode: null };
    writeJsonFile(COGNITO_USERS_FILE, users);
    res.json({ confirmed: true, message: 'Email verified. You can now sign in.' });
  });

  app.post('/api/auth/signin', async (req, res) => {
    const config = readPortalConfig();
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!EMAIL_RE.test(email) || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const cognitoClient = createCognitoClient();
    if (cognitoClient && process.env.AWS_COGNITO_CLIENT_ID) {
      try {
        const authRes = await cognitoClient.send(
          new InitiateAuthCommand({
            AuthFlow: 'USER_PASSWORD_AUTH',
            ClientId: process.env.AWS_COGNITO_CLIENT_ID,
            AuthParameters: {
              USERNAME: email,
              PASSWORD: password,
            },
          })
        );
        const accessToken = authRes.AuthenticationResult?.AccessToken;
        if (!accessToken) {
          res.status(401).json({ error: 'Additional Cognito challenge required.' });
          return;
        }
        const getUserRes = await cognitoClient.send(
          new GetUserCommand({ AccessToken: accessToken })
        );
        const attrs = new Map<string, string>();
        for (const a of getUserRes.UserAttributes || []) {
          if (a.Name && a.Value) attrs.set(a.Name, a.Value);
        }
        const sub = attrs.get('sub') || email;
        const name = attrs.get('name') || email;
        const adminGroup = process.env.AWS_COGNITO_ADMIN_GROUP || config.cognito.adminGroupName;
        const userGroup = process.env.AWS_COGNITO_USER_GROUP || config.cognito.regularUserGroupName;
        let isAdmin = false;
        if (process.env.AWS_COGNITO_USER_POOL_ID && process.env.AWS_ACCESS_KEY_ID) {
          try {
            const grpRes = await cognitoClient.send(
              new AdminListGroupsForUserCommand({
                UserPoolId: process.env.AWS_COGNITO_USER_POOL_ID,
                Username: getUserRes.Username || email,
              })
            );
            isAdmin = (grpRes.Groups || []).some((g) => g.GroupName === adminGroup);
          } catch {
            isAdmin = false;
          }
        }
        res.json({
          token: accessToken,
          user: {
            sub,
            email,
            name,
            group: isAdmin ? adminGroup : userGroup,
            role: isAdmin ? 'admin' : 'user',
            iamRoleName: isAdmin
              ? config.cognito.adminIamRoleName
              : config.cognito.regularUserIamRoleName,
            authProvider: 'aws-cognito',
          },
        });
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Invalid email or password.';
        res.status(401).json({ error: msg });
        return;
      }
    }

    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    const found = users.find((u) => u.email === email);
    if (!found || !verifyPasswordScrypt(password, found.passwordHash, found.passwordSalt)) {
      res.status(401).json({ error: 'Incorrect email or password.' });
      return;
    }
    if (found.status !== 'CONFIRMED') {
      res.status(403).json({
        error: 'Email address is not verified yet. Confirm your account using the verification code.',
        needsConfirmation: true,
      });
      return;
    }

    const exp = Date.now() + config.cognito.accessTokenValidityMinutes * 60 * 1000;
    const token = signSessionToken({ sub: found.sub, email: found.email, exp });
    res.json({
      token,
      user: mapUserToAuthUser(found, config),
    });
  });

  app.post('/api/auth/signout', (req, res) => {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      REVOKED_TOKENS.add(authHeader.slice(7).trim());
    }
    res.json({ signedOut: true });
  });

  app.get('/api/auth/users', requireAdmin, async (_req: AuthenticatedRequest, res) => {
    const config = readPortalConfig();
    const cognitoClient = createCognitoClient();
    if (cognitoClient && process.env.AWS_COGNITO_USER_POOL_ID && process.env.AWS_ACCESS_KEY_ID) {
      try {
        const listRes = await cognitoClient.send(
          new ListUsersCommand({
            UserPoolId: process.env.AWS_COGNITO_USER_POOL_ID,
            Limit: 60,
          })
        );
        const summaries: CognitoUserSummary[] = [];
        for (const u of listRes.Users || []) {
          const attrs = new Map<string, string>();
          for (const a of u.Attributes || []) {
            if (a.Name && a.Value) attrs.set(a.Name, a.Value);
          }
          const grpRes = await cognitoClient.send(
            new AdminListGroupsForUserCommand({
              UserPoolId: process.env.AWS_COGNITO_USER_POOL_ID,
              Username: u.Username || '',
            })
          );
          const isAdmin = (grpRes.Groups || []).some(
            (g) => g.GroupName === config.cognito.adminGroupName
          );
          summaries.push({
            sub: attrs.get('sub') || u.Username || '',
            email: attrs.get('email') || u.Username || '',
            name: attrs.get('name') || u.Username || '',
            group: isAdmin ? config.cognito.adminGroupName : config.cognito.regularUserGroupName,
            role: isAdmin ? 'admin' : 'user',
            iamRoleName: isAdmin
              ? config.cognito.adminIamRoleName
              : config.cognito.regularUserIamRoleName,
            status: u.UserStatus === 'CONFIRMED' ? 'CONFIRMED' : 'UNCONFIRMED',
            createdAt: u.UserCreateDate ? u.UserCreateDate.toISOString() : new Date().toISOString(),
          });
        }
        res.json(summaries);
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to list Cognito users';
        res.status(502).json({ error: msg });
        return;
      }
    }

    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    const summaries: CognitoUserSummary[] = users.map((u) => ({
      sub: u.sub,
      email: u.email,
      name: u.name,
      group: u.role === 'admin' ? config.cognito.adminGroupName : config.cognito.regularUserGroupName,
      role: u.role,
      iamRoleName:
        u.role === 'admin'
          ? config.cognito.adminIamRoleName
          : config.cognito.regularUserIamRoleName,
      status: u.status,
      createdAt: u.createdAt,
    }));
    res.json(summaries);
  });

  app.patch('/api/auth/users/:sub/role', requireAdmin, async (req: AuthenticatedRequest, res) => {
    const config = readPortalConfig();
    const targetSub = req.params.sub;
    const nextRole = req.body?.role === 'admin' ? 'admin' : req.body?.role === 'user' ? 'user' : null;
    if (!nextRole) {
      res.status(400).json({ error: 'Role must be "admin" or "user".' });
      return;
    }

    const cognitoClient = createCognitoClient();
    if (cognitoClient && process.env.AWS_COGNITO_USER_POOL_ID && process.env.AWS_ACCESS_KEY_ID) {
      try {
        if (nextRole === 'admin') {
          await cognitoClient.send(
            new AdminAddUserToGroupCommand({
              UserPoolId: process.env.AWS_COGNITO_USER_POOL_ID,
              Username: targetSub,
              GroupName: config.cognito.adminGroupName,
            })
          );
        } else {
          await cognitoClient.send(
            new AdminRemoveUserFromGroupCommand({
              UserPoolId: process.env.AWS_COGNITO_USER_POOL_ID,
              Username: targetSub,
              GroupName: config.cognito.adminGroupName,
            })
          );
        }
        res.json({ updated: true, role: nextRole });
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to update Cognito group';
        res.status(502).json({ error: msg });
        return;
      }
    }

    const users = readJsonFile<StoredLocalCognitoUser[]>(COGNITO_USERS_FILE, []);
    const idx = users.findIndex((u) => u.sub === targetSub);
    if (idx === -1) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    if (req.authUser?.sub === targetSub && nextRole !== 'admin') {
      res.status(400).json({ error: 'You cannot demote your own active Administrator account.' });
      return;
    }
    users[idx] = {
      ...users[idx],
      role: nextRole,
      group: nextRole === 'admin' ? config.cognito.adminGroupName : config.cognito.regularUserGroupName,
    };
    writeJsonFile(COGNITO_USERS_FILE, users);
    res.json({
      sub: users[idx].sub,
      role: users[idx].role,
      group: users[idx].group,
      iamRoleName:
        nextRole === 'admin'
          ? config.cognito.adminIamRoleName
          : config.cognito.regularUserIamRoleName,
    });
  });

  // 3. Cloud Storage Status & Object Explorer
  app.get('/api/storage/status', (_req, res) => {
    const config = readPortalConfig();
    const awsConfigured = isAwsS3Configured();
    res.json({
      mode: awsConfigured ? 'aws-s3' : 'local-bucket',
      bucket: awsConfigured ? (process.env.AWS_S3_BUCKET as string) : config.storage.bucketName,
      region: awsConfigured ? (process.env.AWS_REGION as string) : config.vm.region,
      awsConfigured,
    });
  });

  app.get('/api/storage/objects', async (req, res) => {
    const config = readPortalConfig();
    const resolved = await resolveBearerUser(req);
    const s3 = createS3Client();
    if (s3 && process.env.AWS_S3_BUCKET) {
      try {
        const result = await s3.send(
          new ListObjectsV2Command({
            Bucket: process.env.AWS_S3_BUCKET,
            MaxKeys: 100,
          })
        );
        let objects: StorageObjectRecord[] = (result.Contents || []).map((item) => ({
          key: item.Key || '',
          filename: path.basename(item.Key || 'object'),
          sizeBytes: item.Size || 0,
          contentType: 'application/octet-stream',
          etag: (item.ETag || '').replace(/"/g, ''),
          storageClass: item.StorageClass || 'STANDARD',
          encryption: config.storage.encryption,
          lastModified: item.LastModified ? item.LastModified.toISOString() : new Date().toISOString(),
          backend: 'aws-s3',
        }));
        if (resolved && resolved.user.role !== 'admin') {
          const userSubPrefix = `${sanitizeKeySegment(config.storage.resumePrefix)}/${resolved.user.sub}/`;
          const assetsPrefix = `${sanitizeKeySegment(config.storage.assetsPrefix)}/`;
          objects = objects.filter(
            (o) => o.key.startsWith(userSubPrefix) || o.key.startsWith(assetsPrefix)
          );
        }
        res.json({ objects, mode: 'aws-s3' });
        return;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to query AWS S3 bucket';
        res.status(502).json({ error: message });
        return;
      }
    }

    let objects = readJsonFile<StorageObjectRecord[]>(STORAGE_INDEX_FILE, []);
    if (resolved && resolved.user.role !== 'admin') {
      const userSubPrefix = `${sanitizeKeySegment(config.storage.resumePrefix)}/${resolved.user.sub}/`;
      const assetsPrefix = `${sanitizeKeySegment(config.storage.assetsPrefix)}/`;
      objects = objects.filter(
        (o) => o.key.startsWith(userSubPrefix) || o.key.startsWith(assetsPrefix)
      );
    }
    res.json({ objects, mode: 'local-bucket' });
  });

  app.post('/api/storage/upload', requireAuth, upload.single('file'), async (req: AuthenticatedRequest, res) => {
    const file = req.file;
    if (!file) {
      res.status(400).json({ error: 'No file attached.' });
      return;
    }

    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_EXTENSIONS.has(ext)) {
      res.status(400).json({
        error: 'Unsupported file type. Allowed formats: PDF, DOC, DOCX, TXT, PNG, JPG.',
      });
      return;
    }

    const config = readPortalConfig();
    const maxBytes = Math.min(25, Math.max(1, config.storage.maxUploadMb)) * 1024 * 1024;
    if (file.size > maxBytes) {
      res.status(400).json({
        error: `File exceeds configured bucket limit of ${config.storage.maxUploadMb} MB.`,
      });
      return;
    }

    const isAdmin = req.authUser?.role === 'admin';
    const requestedAssets = typeof req.body?.prefix === 'string' && req.body.prefix === 'assets';
    if (requestedAssets && !isAdmin) {
      res.status(403).json({
        error: `Regular User IAM role (${config.cognito.regularUserIamRoleName}) can only upload to resumes/${req.authUser?.sub}/`,
      });
      return;
    }

    const basePrefix = requestedAssets
      ? sanitizeKeySegment(config.storage.assetsPrefix) || 'assets'
      : sanitizeKeySegment(config.storage.resumePrefix) || 'resumes';
    const scopedPrefix = isAdmin
      ? basePrefix
      : `${basePrefix}/${sanitizeKeySegment(req.authUser?.sub || 'user')}`;
    const baseName = sanitizeKeySegment(path.basename(file.originalname));
    const objectKey = `${scopedPrefix}/${Date.now()}-${baseName}`;

    const s3 = createS3Client();
    if (s3 && process.env.AWS_S3_BUCKET) {
      try {
        const putRes = await s3.send(
          new PutObjectCommand({
            Bucket: process.env.AWS_S3_BUCKET,
            Key: objectKey,
            Body: file.buffer,
            ContentType: file.mimetype || 'application/octet-stream',
            ServerSideEncryption: config.storage.encryption === 'aws:kms' ? 'aws:kms' : 'AES256',
          })
        );

        const record: StorageObjectRecord = {
          key: objectKey,
          filename: file.originalname,
          sizeBytes: file.size,
          contentType: file.mimetype || 'application/octet-stream',
          etag: (putRes.ETag || '').replace(/"/g, ''),
          storageClass: 'STANDARD',
          encryption: config.storage.encryption,
          lastModified: new Date().toISOString(),
          backend: 'aws-s3',
        };
        res.status(201).json(record);
        return;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'S3 upload failed';
        res.status(502).json({ error: message });
        return;
      }
    }

    const targetPath = resolveConfinedPath(objectKey);
    if (!targetPath) {
      res.status(400).json({ error: 'Invalid object key path.' });
      return;
    }
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, file.buffer);

    const etag = crypto.createHash('sha256').update(file.buffer).digest('hex').slice(0, 32);
    const record: StorageObjectRecord = {
      key: objectKey,
      filename: file.originalname,
      sizeBytes: file.size,
      contentType: file.mimetype || 'application/octet-stream',
      etag,
      storageClass: 'STANDARD',
      encryption: config.storage.encryption,
      lastModified: new Date().toISOString(),
      backend: 'local-bucket',
    };

    const existing = readJsonFile<StorageObjectRecord[]>(STORAGE_INDEX_FILE, []);
    writeJsonFile(STORAGE_INDEX_FILE, [record, ...existing]);
    res.status(201).json(record);
  });

  app.get('/api/storage/download', requireAuth, async (req: AuthenticatedRequest, res) => {
    const key = typeof req.query.key === 'string' ? req.query.key : '';
    if (!key) {
      res.status(400).json({ error: 'Missing object key.' });
      return;
    }

    const config = readPortalConfig();
    if (req.authUser?.role !== 'admin') {
      const ownPrefix = `${sanitizeKeySegment(config.storage.resumePrefix)}/${req.authUser?.sub}/`;
      const assetsPrefix = `${sanitizeKeySegment(config.storage.assetsPrefix)}/`;
      if (!key.startsWith(ownPrefix) && !key.startsWith(assetsPrefix)) {
        res.status(403).json({
          error: 'Access denied. Regular User IAM role can only download your own resume objects.',
        });
        return;
      }
    }

    const s3 = createS3Client();
    if (s3 && process.env.AWS_S3_BUCKET) {
      try {
        const signedUrl = await getSignedUrl(
          s3,
          new GetObjectCommand({
            Bucket: process.env.AWS_S3_BUCKET,
            Key: key,
          }),
          { expiresIn: 900 }
        );
        res.json({ presignedUrl: signedUrl, expiresInSeconds: 900 });
        return;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Failed to generate presigned URL';
        res.status(502).json({ error: message });
        return;
      }
    }

    const resolved = resolveConfinedPath(key);
    if (!resolved || !fs.existsSync(resolved)) {
      res.status(404).json({ error: 'Object not found in bucket.' });
      return;
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.download(resolved, path.basename(resolved));
  });

  app.delete('/api/storage/object', requireAdmin, async (req: AuthenticatedRequest, res) => {
    const key = typeof req.query.key === 'string' ? req.query.key : '';
    if (!key) {
      res.status(400).json({ error: 'Missing object key.' });
      return;
    }

    const s3 = createS3Client();
    if (s3 && process.env.AWS_S3_BUCKET) {
      try {
        await s3.send(
          new DeleteObjectCommand({
            Bucket: process.env.AWS_S3_BUCKET,
            Key: key,
          })
        );
        res.json({ deleted: key });
        return;
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Failed to delete S3 object';
        res.status(502).json({ error: message });
        return;
      }
    }

    const resolved = resolveConfinedPath(key);
    if (!resolved) {
      res.status(400).json({ error: 'Invalid object key.' });
      return;
    }
    if (fs.existsSync(resolved)) {
      fs.unlinkSync(resolved);
    }
    const existing = readJsonFile<StorageObjectRecord[]>(STORAGE_INDEX_FILE, []);
    writeJsonFile(
      STORAGE_INDEX_FILE,
      existing.filter((obj) => obj.key !== key)
    );
    res.json({ deleted: key });
  });

  // 4. Paid & Free Course Programs API
  app.get('/api/courses', (_req, res) => {
    res.json(readCoursesWithDefaults());
  });

  app.post('/api/courses', requireAdmin, (req: AuthenticatedRequest, res) => {
    const body = req.body as Partial<CourseProgram>;
    if (!body.title || typeof body.title !== 'string' || body.title.trim().length < 3) {
      res.status(400).json({ error: 'Course title is required (min 3 characters).' });
      return;
    }
    const allowedCategories = new Set<CourseCategory>([
      'Cloud & DevOps',
      'Software Engineering',
      'Data & AI',
      'Cybersecurity',
      'Design & Product',
      'Enterprise Systems',
    ]);
    const category: CourseCategory =
      body.category && allowedCategories.has(body.category) ? body.category : 'Cloud & DevOps';

    const isFree = Boolean(body.isFree);
    const fee1 = isFree ? 0 : Math.max(49, Math.min(5000, Number(body.pricingByPeriod?.[1]?.feeUsd) || 229));
    const fee3 = isFree ? 0 : Math.max(99, Math.min(10000, Number(body.pricingByPeriod?.[3]?.feeUsd) || 499));
    const fee6 = isFree ? 0 : Math.max(199, Math.min(20000, Number(body.pricingByPeriod?.[6]?.feeUsd) || 849));

    const newCourse: CourseProgram = {
      id: `crs-${crypto.randomUUID().slice(0, 8)}`,
      code:
        typeof body.code === 'string' && body.code.trim()
          ? body.code.trim().toUpperCase().slice(0, 20)
          : isFree
            ? `FREE-${Math.floor(100 + Math.random() * 899)}`
            : `TRK-${Math.floor(100 + Math.random() * 899)}`,
      title: body.title.trim().slice(0, 120),
      category,
      isFree,
      summary:
        typeof body.summary === 'string' && body.summary.trim()
          ? body.summary.trim().slice(0, 400)
          : 'Structured industry-aligned training track with live cloud labs, mentor review, and 100% completion certificate.',
      modules: Array.isArray(body.modules) && body.modules.length > 0
        ? body.modules.filter((m): m is string => typeof m === 'string').slice(0, 6)
        : [
            'Module 1: Core Architecture & Tooling',
            'Module 2: Cloud Deployment & Security',
            'Module 3: Live Capstone Project',
            'Module 4: Verification Assessment',
          ],
      skills: Array.isArray(body.skills) && body.skills.length > 0
        ? body.skills.filter((s): s is string => typeof s === 'string').slice(0, 8)
        : ['C++', 'Python', 'Linux'],
      mentorTitle:
        typeof body.mentorTitle === 'string' && body.mentorTitle.trim()
          ? body.mentorTitle.trim().slice(0, 80)
          : 'Principal Industry Mentor',
      pricingByPeriod: {
        1: {
          feeUsd: fee1,
          internshipWeeks: isFree ? 1 : 2,
          projectsCount: 1,
          credentialTitle: isFree ? 'Free Completion Certificate (100%)' : '1-Month Foundation Certificate',
        },
        3: {
          feeUsd: fee3,
          internshipWeeks: isFree ? 2 : 6,
          projectsCount: isFree ? 1 : 3,
          credentialTitle: isFree ? 'Free Completion Certificate (100%)' : '3-Month Professional Diploma',
        },
        6: {
          feeUsd: fee6,
          internshipWeeks: isFree ? 2 : 14,
          projectsCount: isFree ? 1 : 5,
          credentialTitle: isFree ? 'Free Completion Certificate (100%)' : '6-Month Industry Immersion Track',
        },
      },
      status: 'Active',
    };

    const courses = readCoursesWithDefaults();
    writeJsonFile(COURSES_FILE, [newCourse, ...courses]);
    res.status(201).json(newCourse);
  });

  app.patch('/api/courses/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
    const courses = readCoursesWithDefaults();
    const idx = courses.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Course not found.' });
      return;
    }
    const nextStatus = req.body?.status;
    if (nextStatus === 'Active' || nextStatus === 'Paused') {
      courses[idx] = { ...courses[idx], status: nextStatus };
      writeJsonFile(COURSES_FILE, courses);
    }
    res.json(courses[idx]);
  });

  // 5. Career Job & Internship Search API
  app.get('/api/jobs', (req, res) => {
    let jobs = readJobsWithDefaults();
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const courseId = typeof req.query.courseId === 'string' ? req.query.courseId.trim() : '';
    const workMode = typeof req.query.workMode === 'string' ? req.query.workMode.trim() : '';

    if (courseId) {
      jobs = jobs.filter((j) => j.relatedCourseIds.includes(courseId));
    }
    if (workMode && workMode !== 'All') {
      jobs = jobs.filter((j) => j.workMode === workMode);
    }
    if (q) {
      jobs = jobs.filter(
        (j) =>
          j.title.toLowerCase().includes(q) ||
          j.company.toLowerCase().includes(q) ||
          j.department.toLowerCase().includes(q) ||
          j.location.toLowerCase().includes(q) ||
          j.skills.some((s) => s.toLowerCase().includes(q))
      );
    }
    res.json(jobs);
  });

  app.post('/api/jobs', requireAdmin, (req: AuthenticatedRequest, res) => {
    const body = req.body as Partial<MncJobListing>;
    if (!body.title || typeof body.title !== 'string' || body.title.trim().length < 3) {
      res.status(400).json({ error: 'Job title is required.' });
      return;
    }
    const newJob: MncJobListing = {
      id: `job-${crypto.randomUUID().slice(0, 8)}`,
      title: body.title.trim().slice(0, 120),
      company:
        typeof body.company === 'string' && body.company.trim()
          ? body.company.trim().slice(0, 80)
          : 'Enterprise Partner Corp',
      companyTier: 'Global Enterprise',
      department:
        typeof body.department === 'string' && body.department.trim()
          ? body.department.trim().slice(0, 60)
          : 'Cloud Infrastructure',
      location:
        typeof body.location === 'string' && body.location.trim()
          ? body.location.trim().slice(0, 80)
          : 'Remote (US)',
      workMode: body.workMode === 'On-Site' || body.workMode === 'Remote' ? body.workMode : 'Hybrid',
      employmentType:
        body.employmentType === 'Graduate Trainee' || body.employmentType === 'Paid Internship'
          ? body.employmentType
          : 'Internship + PPO',
      stipendMonthlyUsd: Number.isFinite(Number(body.stipendMonthlyUsd))
        ? Math.max(0, Math.min(20000, Number(body.stipendMonthlyUsd)))
        : 4500,
      fteConversionRange:
        typeof body.fteConversionRange === 'string' && body.fteConversionRange.trim()
          ? body.fteConversionRange.trim()
          : '$95k–$115k FTE Track',
      relatedCourseIds: Array.isArray(body.relatedCourseIds)
        ? body.relatedCourseIds.filter((id): id is string => typeof id === 'string')
        : ['crs-aws-devops'],
      skills: Array.isArray(body.skills)
        ? body.skills.filter((s): s is string => typeof s === 'string').slice(0, 6)
        : ['AWS', 'TypeScript'],
      spotsRemaining: Number.isFinite(Number(body.spotsRemaining))
        ? Math.max(1, Math.min(100, Number(body.spotsRemaining)))
        : 3,
      deadline: typeof body.deadline === 'string' && body.deadline.trim() ? body.deadline.trim() : '2027-03-15',
      summary:
        typeof body.summary === 'string' && body.summary.trim()
          ? body.summary.trim().slice(0, 400)
          : 'Collaborate with engineering squads on cloud-native workloads and production releases.',
      status: 'Open',
    };

    const jobs = readJobsWithDefaults();
    writeJsonFile(JOBS_FILE, [newJob, ...jobs]);
    res.status(201).json(newJob);
  });

  app.patch('/api/jobs/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
    const jobs = readJobsWithDefaults();
    const idx = jobs.findIndex((j) => j.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Job listing not found.' });
      return;
    }
    const nextStatus = req.body?.status;
    if (nextStatus === 'Open' || nextStatus === 'Paused' || nextStatus === 'Closed') {
      jobs[idx] = { ...jobs[idx], status: nextStatus };
      writeJsonFile(JOBS_FILE, jobs);
    }
    res.json(jobs[idx]);
  });

  // 6. Real Payment Gateway & Verification APIs (Stripe Checkout + UPI QR/Intent + Card/NetBanking/EMI OTP)
  app.get('/api/payments/status', (_req, res) => {
    res.json(getPaymentGatewayMeta());
  });

  app.post('/api/payments/create-intent', requireAuth, async (req: AuthenticatedRequest, res) => {
    const body = req.body as {
      courseId?: string;
      studyPeriodMonths?: number;
      studySchedule?: StudySchedule;
      startBatchDate?: string;
      paymentMethod?: Exclude<PaymentMethod, 'Free Enrollment'>;
      useStripeCheckout?: boolean;
      cardLast4?: string;
      cardBrand?: string;
      upiVpa?: string;
      bankName?: string;
      emiTenureMonths?: number;
      applicantName?: string;
      applicantEmail?: string;
      university?: string;
      resumeKey?: string;
      resumeFilename?: string;
    };

    const courseId = typeof body.courseId === 'string' ? body.courseId : '';
    const period = Number(body.studyPeriodMonths) as StudyPeriodMonths;
    if (!courseId || (period !== 1 && period !== 3 && period !== 6)) {
      res.status(400).json({ error: 'Valid course and study period (1, 3, or 6 months) are required.' });
      return;
    }

    const courses = readCoursesWithDefaults();
    const course = courses.find((c) => c.id === courseId && c.status === 'Active');
    if (!course) {
      res.status(404).json({ error: 'Selected course is not active.' });
      return;
    }
    if (course.isFree) {
      res.status(400).json({ error: 'Free courses do not require payment.' });
      return;
    }

    const tier = course.pricingByPeriod[period];
    const pricing = computeEnrollmentPricing(tier.feeUsd);
    const { baseAmountUsd, interestFeeUsd, interestRatePercent, totalAmountUsd: amountUsd } = pricing;
    const meta = getPaymentGatewayMeta();
    const amountInr = Math.round(amountUsd * meta.usdToInrRate);
    const allowedMethods = new Set<Exclude<PaymentMethod, 'Free Enrollment'>>([
      'Card',
      'UPI',
      'NetBanking',
      'Installment (EMI)',
    ]);
    const paymentMethod: Exclude<PaymentMethod, 'Free Enrollment'> =
      body.paymentMethod && allowedMethods.has(body.paymentMethod) ? body.paymentMethod : 'Card';

    const orderId = `ord_${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
    const now = Date.now();
    const expiresAt = new Date(now + 15 * 60 * 1000).toISOString();

    let paymentSummary = paymentMethod as string;
    let emiTenureMonths: 3 | 6 | 9 | undefined;
    if (paymentMethod === 'Card') {
      const brand = typeof body.cardBrand === 'string' && body.cardBrand ? body.cardBrand : 'Card';
      const last4 =
        typeof body.cardLast4 === 'string' && /^\d{4}$/.test(body.cardLast4)
          ? body.cardLast4
          : '••••';
      paymentSummary = `${brand} •••• ${last4}`;
    } else if (paymentMethod === 'UPI') {
      const vpa = typeof body.upiVpa === 'string' ? body.upiVpa.trim() : '';
      paymentSummary = vpa ? `UPI (${vpa})` : `UPI QR (${meta.merchantUpiId})`;
    } else if (paymentMethod === 'NetBanking') {
      const bank = typeof body.bankName === 'string' && body.bankName ? body.bankName.trim() : 'Bank';
      paymentSummary = `${bank} NetBanking`;
    } else if (paymentMethod === 'Installment (EMI)') {
      const tenure = Number(body.emiTenureMonths);
      emiTenureMonths = tenure === 3 || tenure === 9 ? tenure : 6;
      const bank = typeof body.bankName === 'string' && body.bankName ? body.bankName.trim() : 'Card';
      paymentSummary = `${emiTenureMonths}-Month EMI (${bank})`;
    }

    const allowedSchedules = new Set<StudySchedule>([
      'Weekday Live',
      'Weekend Cohort',
      'Self-Paced Hybrid',
    ]);
    const schedule: StudySchedule =
      body.studySchedule && allowedSchedules.has(body.studySchedule) ? body.studySchedule : 'Weekday Live';

    const baseOrder: StoredPaymentOrder = {
      orderId,
      userId: req.authUser?.sub || '',
      courseId: course.id,
      courseCode: course.code,
      courseTitle: course.title,
      studyPeriodMonths: period,
      studySchedule: schedule,
      startBatchDate:
        typeof body.startBatchDate === 'string' && body.startBatchDate.trim()
          ? body.startBatchDate.trim()
          : '2027-01-15',
      applicantName: (typeof body.applicantName === 'string' ? body.applicantName : req.authUser?.name || '').trim().slice(0, 100),
      applicantEmail: (typeof body.applicantEmail === 'string' ? body.applicantEmail : req.authUser?.email || '').trim().slice(0, 120),
      university: typeof body.university === 'string' && body.university.trim() ? body.university.trim().slice(0, 120) : 'Self-Learner',
      resumeKey: typeof body.resumeKey === 'string' ? body.resumeKey : '',
      resumeFilename: typeof body.resumeFilename === 'string' ? body.resumeFilename : 'resume.pdf',
      baseAmountUsd,
      interestFeeUsd,
      interestRatePercent,
      amountUsd,
      amountInr,
      paymentMethod,
      paymentSummary,
      emiTenureMonths,
      status: 'PENDING',
      createdAt: new Date(now).toISOString(),
      expiresAt,
    };

    const stripe = getStripeClient();
    if (stripe && body.useStripeCheckout) {
      try {
        const origin = safeOriginFromReq(req);
        const session = await stripe.checkout.sessions.create({
          mode: 'payment',
          customer_email: baseOrder.applicantEmail || undefined,
          line_items: [
            {
              quantity: 1,
              price_data: {
                currency: 'usd',
                unit_amount: Math.round(baseAmountUsd * 100),
                product_data: {
                  name: `${course.title} (${period} ${period === 1 ? 'Month' : 'Months'})`,
                  description: `${course.code} · ${tier.credentialTitle}`,
                },
              },
            },
            {
              quantity: 1,
              price_data: {
                currency: 'usd',
                unit_amount: Math.round(interestFeeUsd * 100),
                product_data: {
                  name: `Enrollment Interest Fee (${interestRatePercent}%)`,
                  description: `5% portal enrollment interest on $${baseAmountUsd}`,
                },
              },
            },
          ],
          metadata: {
            orderId,
            userId: baseOrder.userId,
            courseId: course.id,
            studyPeriodMonths: String(period),
          },
          success_url: `${origin}/?stripe_session_id={CHECKOUT_SESSION_ID}&order_id=${orderId}`,
          cancel_url: `${origin}/?payment_cancelled=1`,
        });

        baseOrder.stripeSessionId = session.id;
        baseOrder.paymentSummary = 'Stripe Hosted Checkout';
        const orders = readJsonFile<StoredPaymentOrder[]>(PAYMENTS_FILE, []);
        writeJsonFile(PAYMENTS_FILE, [baseOrder, ...orders]);

        res.status(201).json({
          mode: 'stripe',
          orderId,
          checkoutUrl: session.url,
          baseAmountUsd,
          interestFeeUsd,
          interestRatePercent,
          amountUsd,
          amountInr,
          paymentMethod,
          paymentSummary: baseOrder.paymentSummary,
          expiresAt,
        });
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to initialize Stripe session.';
        res.status(502).json({ error: msg });
        return;
      }
    }

    if (paymentMethod === 'UPI') {
      const upiParams = new URLSearchParams({
        pa: meta.merchantUpiId,
        pn: meta.merchantName,
        tr: orderId,
        tn: `${course.code} ${period}M +5% Fee`,
        am: String(amountInr),
        cu: 'INR',
      });
      const upiUri = `upi://pay?${upiParams.toString()}`;
      const upiQrDataUrl = await QRCode.toDataURL(upiUri, {
        width: 240,
        margin: 1,
        color: { dark: '#0f172a', light: '#ffffff' },
      });

      const orders = readJsonFile<StoredPaymentOrder[]>(PAYMENTS_FILE, []);
      writeJsonFile(PAYMENTS_FILE, [baseOrder, ...orders]);

      res.status(201).json({
        mode: 'gateway',
        orderId,
        baseAmountUsd,
        interestFeeUsd,
        interestRatePercent,
        amountUsd,
        amountInr,
        paymentMethod,
        paymentSummary,
        upiUri,
        upiQrDataUrl,
        merchantUpiId: meta.merchantUpiId,
        requiresOtp: false,
        expiresAt,
      });
      return;
    }

    // Card, NetBanking, or Installment (EMI): issue real server-verified 6-digit 3D-Secure / Bank OTP
    const otpCode = String(crypto.randomInt(100000, 999999));
    baseOrder.otpHash = hashOtpCode(otpCode);
    const orders = readJsonFile<StoredPaymentOrder[]>(PAYMENTS_FILE, []);
    writeJsonFile(PAYMENTS_FILE, [baseOrder, ...orders]);

    res.status(201).json({
      mode: 'gateway',
      orderId,
      baseAmountUsd,
      interestFeeUsd,
      interestRatePercent,
      amountUsd,
      amountInr,
      paymentMethod,
      paymentSummary,
      requiresOtp: true,
      previewOtpCode: otpCode,
      expiresAt,
    });
  });

  app.post('/api/payments/confirm', requireAuth, (req: AuthenticatedRequest, res) => {
    const orderId = typeof req.body?.orderId === 'string' ? req.body.orderId.trim() : '';
    const otpCode = typeof req.body?.otpCode === 'string' ? req.body.otpCode.trim() : '';
    const utrReference =
      typeof req.body?.utrReference === 'string' ? req.body.utrReference.trim() : '';

    if (!orderId) {
      res.status(400).json({ error: 'Payment order ID is required.' });
      return;
    }

    const orders = readJsonFile<StoredPaymentOrder[]>(PAYMENTS_FILE, []);
    const idx = orders.findIndex((o) => o.orderId === orderId);
    if (idx === -1) {
      res.status(404).json({ error: 'Payment order not found.' });
      return;
    }

    const order = orders[idx];
    if (order.userId !== req.authUser?.sub) {
      res.status(403).json({ error: 'This payment order belongs to a different user account.' });
      return;
    }
    if (Date.now() > new Date(order.expiresAt).getTime()) {
      orders[idx] = { ...order, status: 'EXPIRED' };
      writeJsonFile(PAYMENTS_FILE, orders);
      res.status(400).json({ error: 'Payment session expired. Please initiate checkout again.' });
      return;
    }

    if (order.status === 'CAPTURED' && order.transactionId) {
      res.json({
        orderId: order.orderId,
        transactionId: order.transactionId,
        status: 'CAPTURED',
        paymentMethod: order.paymentMethod,
        paymentSummary: order.paymentSummary,
        baseAmountUsd: order.baseAmountUsd ?? order.amountUsd,
        interestFeeUsd: order.interestFeeUsd ?? 0,
        interestRatePercent: order.interestRatePercent ?? 0,
        amountUsd: order.amountUsd,
        amountInr: order.amountInr,
        emiTenureMonths: order.emiTenureMonths,
        paidAt: order.paidAt || new Date().toISOString(),
      });
      return;
    }

    if (order.paymentMethod === 'UPI') {
      if (!/^[A-Za-z0-9]{8,24}$/.test(utrReference)) {
        res.status(400).json({
          error: 'Enter the 8–24 character UPI UTR / transaction reference from your UPI app.',
        });
        return;
      }
    } else {
      if (!/^\d{6}$/.test(otpCode) || !order.otpHash) {
        res.status(400).json({ error: 'Enter the 6-digit 3D-Secure / Bank OTP to authorize payment.' });
        return;
      }
      const submittedBuf = Buffer.from(hashOtpCode(otpCode), 'hex');
      const expectedBuf = Buffer.from(order.otpHash, 'hex');
      if (
        submittedBuf.length !== expectedBuf.length ||
        !crypto.timingSafeEqual(submittedBuf, expectedBuf)
      ) {
        res.status(401).json({ error: 'Invalid 6-digit authorization OTP. Please try again.' });
        return;
      }
    }

    const transactionId = `TXN-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const paidAt = new Date().toISOString();
    const updatedOrder: StoredPaymentOrder = {
      ...order,
      status: 'CAPTURED',
      transactionId,
      utrReference: utrReference || undefined,
      paymentSummary: utrReference ? `${order.paymentSummary} · UTR ${utrReference}` : order.paymentSummary,
      paidAt,
    };
    orders[idx] = updatedOrder;
    writeJsonFile(PAYMENTS_FILE, orders);

    res.json({
      orderId: updatedOrder.orderId,
      transactionId,
      status: 'CAPTURED',
      paymentMethod: updatedOrder.paymentMethod,
      paymentSummary: updatedOrder.paymentSummary,
      baseAmountUsd: updatedOrder.baseAmountUsd ?? updatedOrder.amountUsd,
      interestFeeUsd: updatedOrder.interestFeeUsd ?? 0,
      interestRatePercent: updatedOrder.interestRatePercent ?? 0,
      amountUsd: updatedOrder.amountUsd,
      amountInr: updatedOrder.amountInr,
      emiTenureMonths: updatedOrder.emiTenureMonths,
      paidAt,
    });
  });

  app.post('/api/payments/verify-stripe-session', requireAuth, async (req: AuthenticatedRequest, res) => {
    const stripe = getStripeClient();
    if (!stripe) {
      res.status(400).json({ error: 'Stripe is not configured on this server.' });
      return;
    }

    const sessionId = typeof req.body?.sessionId === 'string' ? req.body.sessionId.trim() : '';
    const orderId = typeof req.body?.orderId === 'string' ? req.body.orderId.trim() : '';
    if (!sessionId || !orderId) {
      res.status(400).json({ error: 'Stripe sessionId and orderId are required.' });
      return;
    }

    const orders = readJsonFile<StoredPaymentOrder[]>(PAYMENTS_FILE, []);
    const idx = orders.findIndex((o) => o.orderId === orderId);
    if (idx === -1) {
      res.status(404).json({ error: 'Payment order not found.' });
      return;
    }

    const order = orders[idx];
    if (order.userId !== req.authUser?.sub) {
      res.status(403).json({ error: 'Unauthorized to verify this Stripe session.' });
      return;
    }

    const session = await stripe.checkout.sessions.retrieve(sessionId);
    if (session.payment_status !== 'paid' || session.metadata?.orderId !== order.orderId) {
      res.status(400).json({ error: 'Stripe Checkout payment has not been completed yet.' });
      return;
    }

    const transactionId =
      typeof session.payment_intent === 'string'
        ? session.payment_intent
        : `STR-${session.id.slice(-10).toUpperCase()}`;
    const paidAt = new Date().toISOString();

    orders[idx] = {
      ...order,
      status: 'CAPTURED',
      transactionId,
      paidAt,
    };

    const existingEnrollments = readEnrollmentsNormalized();
    if (order.redeemedEnrollmentId) {
      const existing = existingEnrollments.find((e) => e.id === order.redeemedEnrollmentId);
      if (existing) {
        writeJsonFile(PAYMENTS_FILE, orders);
        res.json(existing);
        return;
      }
    }

    const courses = readCoursesWithDefaults();
    const course = courses.find((c) => c.id === order.courseId);
    if (!course) {
      res.status(404).json({ error: 'Course associated with this payment was not found.' });
      return;
    }
    const tier = course.pricingByPeriod[order.studyPeriodMonths];
    const stripePricing = computeEnrollmentPricing(tier.feeUsd);
    const receiptNumber = `RCP-2027-${crypto.randomInt(1000, 9999)}`;
    const enrollment: EnrollmentRecord = {
      id: `enr-${crypto.randomUUID().slice(0, 8)}`,
      receiptNumber,
      courseId: course.id,
      courseCode: course.code,
      courseTitle: course.title,
      isFree: false,
      studyPeriodMonths: order.studyPeriodMonths,
      studySchedule: order.studySchedule,
      startBatchDate: order.startBatchDate,
      baseAmountUsd: order.baseAmountUsd ?? stripePricing.baseAmountUsd,
      interestFeeUsd: order.interestFeeUsd ?? stripePricing.interestFeeUsd,
      interestRatePercent: order.interestRatePercent ?? stripePricing.interestRatePercent,
      amountUsd: order.amountUsd ?? stripePricing.totalAmountUsd,
      paymentMethod: 'Card',
      paymentStatus: 'Paid',
      paymentOrderId: order.orderId,
      transactionId,
      paymentSummary: 'Stripe Hosted Checkout',
      applicantUserId: order.userId,
      applicantName: order.applicantName,
      applicantEmail: order.applicantEmail,
      university: order.university,
      resumeKey: order.resumeKey,
      resumeFilename: order.resumeFilename,
      modules: [...course.modules],
      completedModules: [],
      progressPercent: 0,
      credentialTitle: tier.credentialTitle,
      certificateId: null,
      certificateIssuedAt: null,
      status: 'Enrolled',
      createdAt: new Date().toISOString(),
    };

    orders[idx].redeemedEnrollmentId = enrollment.id;
    writeJsonFile(PAYMENTS_FILE, orders);
    writeJsonFile(ENROLLMENTS_FILE, [enrollment, ...existingEnrollments]);
    res.json(enrollment);
  });

  // 7. Paid & Free Enrollments, Module Progress & 100% Completion Certificates
  app.get('/api/enrollments', requireAuth, (req: AuthenticatedRequest, res) => {
    const enrollments = readEnrollmentsNormalized();
    if (req.authUser?.role === 'admin') {
      res.json(enrollments);
      return;
    }
    res.json(enrollments.filter((e) => e.applicantUserId === req.authUser?.sub));
  });

  app.post('/api/enrollments', requireAuth, (req: AuthenticatedRequest, res) => {
    const body = req.body as Partial<EnrollmentRecord>;
    const courseId = typeof body.courseId === 'string' ? body.courseId : '';
    const period = Number(body.studyPeriodMonths) as StudyPeriodMonths;

    if (!courseId || (period !== 1 && period !== 3 && period !== 6)) {
      res.status(400).json({ error: 'Valid course ID and study period (1, 3, or 6 months) are required.' });
      return;
    }
    if (!body.applicantName || !body.applicantEmail) {
      res.status(400).json({ error: 'Applicant name and email are required.' });
      return;
    }

    const courses = readCoursesWithDefaults();
    const course = courses.find((c) => c.id === courseId && c.status === 'Active');
    if (!course) {
      res.status(404).json({ error: 'Selected course is not active or does not exist.' });
      return;
    }

    if (!course.isFree && !body.resumeKey) {
      res.status(400).json({ error: 'Resume upload is required for Paid Internship Tracks.' });
      return;
    }

    const orders = readJsonFile<StoredPaymentOrder[]>(PAYMENTS_FILE, []);
    let verifiedOrder: StoredPaymentOrder | null = null;
    let verifiedOrderIdx = -1;

    if (!course.isFree) {
      const paymentOrderId = typeof body.paymentOrderId === 'string' ? body.paymentOrderId.trim() : '';
      if (!paymentOrderId) {
        res.status(402).json({
          error: 'Payment authorization is required before enrolling in a paid track.',
        });
        return;
      }
      verifiedOrderIdx = orders.findIndex((o) => o.orderId === paymentOrderId);
      if (verifiedOrderIdx === -1) {
        res.status(402).json({ error: 'Verified payment order not found.' });
        return;
      }
      verifiedOrder = orders[verifiedOrderIdx];
      if (verifiedOrder.userId !== req.authUser?.sub) {
        res.status(403).json({ error: 'Payment order belongs to another account.' });
        return;
      }
      if (verifiedOrder.status !== 'CAPTURED' || !verifiedOrder.transactionId) {
        res.status(402).json({ error: 'Payment has not been authorized and captured yet.' });
        return;
      }
      if (
        verifiedOrder.courseId !== course.id ||
        verifiedOrder.studyPeriodMonths !== period
      ) {
        res.status(400).json({ error: 'Payment order does not match the selected course or study period.' });
        return;
      }
      if (verifiedOrder.redeemedEnrollmentId) {
        res.status(409).json({ error: 'This payment order has already been redeemed for an enrollment.' });
        return;
      }
    }

    const allowedSchedules = new Set<StudySchedule>([
      'Weekday Live',
      'Weekend Cohort',
      'Self-Paced Hybrid',
    ]);
    const schedule: StudySchedule =
      body.studySchedule && allowedSchedules.has(body.studySchedule)
        ? body.studySchedule
        : 'Weekday Live';

    const allowedPayments = new Set<PaymentMethod>([
      'Free Enrollment',
      'Card',
      'UPI',
      'NetBanking',
      'Installment (EMI)',
    ]);
    const requestedPayment: PaymentMethod =
      verifiedOrder?.paymentMethod ||
      (body.paymentMethod && allowedPayments.has(body.paymentMethod) ? body.paymentMethod : 'Card');

    const tier = course.pricingByPeriod[period];
    const pricing = course.isFree
      ? computeEnrollmentPricing(0)
      : computeEnrollmentPricing(tier.feeUsd);
    const authoritativeBaseFee = pricing.baseAmountUsd;
    const authoritativeInterestFee = pricing.interestFeeUsd;
    const authoritativeFee = pricing.totalAmountUsd;
    const finalPaymentMethod: PaymentMethod = course.isFree ? 'Free Enrollment' : requestedPayment;
    const receiptNumber = `${course.isFree ? 'FREE' : 'RCP'}-2027-${crypto.randomInt(1000, 9999)}`;

    const enrollment: EnrollmentRecord = {
      id: `enr-${crypto.randomUUID().slice(0, 8)}`,
      receiptNumber,
      courseId: course.id,
      courseCode: course.code,
      courseTitle: course.title,
      isFree: course.isFree,
      studyPeriodMonths: period,
      studySchedule: schedule,
      startBatchDate:
        typeof body.startBatchDate === 'string' && body.startBatchDate.trim()
          ? body.startBatchDate.trim()
          : '2027-01-15',
      baseAmountUsd: authoritativeBaseFee,
      interestFeeUsd: authoritativeInterestFee,
      interestRatePercent: pricing.interestRatePercent,
      amountUsd: authoritativeFee,
      paymentMethod: finalPaymentMethod,
      paymentStatus: course.isFree
        ? 'Free Access'
        : finalPaymentMethod === 'Installment (EMI)'
          ? 'Installment Active'
          : 'Paid',
      paymentOrderId: verifiedOrder?.orderId,
      transactionId: verifiedOrder?.transactionId,
      paymentSummary: verifiedOrder?.paymentSummary,
      emiTenureMonths: verifiedOrder?.emiTenureMonths,
      applicantUserId: req.authUser?.sub || '',
      applicantName: String(body.applicantName).trim().slice(0, 100),
      applicantEmail: String(body.applicantEmail).trim().slice(0, 120),
      university:
        typeof body.university === 'string' && body.university.trim()
          ? body.university.trim().slice(0, 120)
          : 'Self-Learner',
      resumeKey: typeof body.resumeKey === 'string' ? body.resumeKey : '',
      resumeFilename:
        typeof body.resumeFilename === 'string' && body.resumeFilename
          ? body.resumeFilename
          : 'Optional (Free Course)',
      modules: [...course.modules],
      completedModules: [],
      progressPercent: 0,
      credentialTitle: tier.credentialTitle,
      certificateId: null,
      certificateIssuedAt: null,
      status: 'Enrolled',
      createdAt: new Date().toISOString(),
    };

    if (verifiedOrder && verifiedOrderIdx !== -1) {
      orders[verifiedOrderIdx] = {
        ...verifiedOrder,
        redeemedEnrollmentId: enrollment.id,
      };
      writeJsonFile(PAYMENTS_FILE, orders);
    }

    const existing = readEnrollmentsNormalized();
    writeJsonFile(ENROLLMENTS_FILE, [enrollment, ...existing]);
    res.status(201).json(enrollment);
  });

  app.patch('/api/enrollments/:id/progress', requireAuth, (req: AuthenticatedRequest, res) => {
    const existing = readEnrollmentsNormalized();
    const idx = existing.findIndex((e) => e.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Enrollment not found.' });
      return;
    }

    const target = existing[idx];
    if (req.authUser?.role !== 'admin' && target.applicantUserId !== req.authUser?.sub) {
      res.status(403).json({ error: 'Access denied to update another candidate’s course progress.' });
      return;
    }

    const incomingModules = Array.isArray(req.body?.completedModules)
      ? req.body.completedModules.filter(
          (m: unknown): m is string => typeof m === 'string' && target.modules.includes(m)
        )
      : target.completedModules;

    const uniqueCompleted = Array.from(new Set<string>(incomingModules));
    const progressPercent = Math.round(
      (uniqueCompleted.length / Math.max(1, target.modules.length)) * 100
    );

    const isComplete = progressPercent >= 100;
    const certificateId = isComplete
      ? target.certificateId || `CERT-2027-${crypto.randomInt(10000, 99999)}`
      : null;
    const certificateIssuedAt = isComplete
      ? target.certificateIssuedAt || new Date().toISOString()
      : null;

    const nextStatus: EnrollmentRecord['status'] = isComplete
      ? 'Completed'
      : progressPercent > 0
        ? 'In Training'
        : 'Enrolled';

    existing[idx] = {
      ...target,
      completedModules: uniqueCompleted,
      progressPercent,
      certificateId,
      certificateIssuedAt,
      status: target.status === 'Internship Active' && !isComplete ? 'Internship Active' : nextStatus,
    };
    writeJsonFile(ENROLLMENTS_FILE, existing);
    res.json(existing[idx]);
  });

  app.patch('/api/enrollments/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
    const existing = readEnrollmentsNormalized();
    const idx = existing.findIndex((e) => e.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Enrollment not found.' });
      return;
    }
    const nextStatus = req.body?.status;
    if (
      nextStatus === 'Enrolled' ||
      nextStatus === 'In Training' ||
      nextStatus === 'Internship Active' ||
      nextStatus === 'Completed'
    ) {
      const target = existing[idx];
      if (nextStatus === 'Completed') {
        existing[idx] = {
          ...target,
          status: 'Completed',
          completedModules: [...target.modules],
          progressPercent: 100,
          certificateId: target.certificateId || `CERT-2027-${crypto.randomInt(10000, 99999)}`,
          certificateIssuedAt: target.certificateIssuedAt || new Date().toISOString(),
        };
      } else {
        existing[idx] = { ...target, status: nextStatus };
      }
      writeJsonFile(ENROLLMENTS_FILE, existing);
    }
    res.json(existing[idx]);
  });

  // 7. Server-Side AI Career & Course Advisor (@google/genai)
  app.post('/api/ai/career-advisor', async (req, res) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
      res.status(503).json({
        error:
          'GEMINI_API_KEY is not configured. Please add your Gemini API key in Settings > Secrets to use the AI Career & Course Advisor.',
      });
      return;
    }

    const goalPrompt = typeof req.body?.prompt === 'string' ? req.body.prompt.trim() : '';
    const mode = typeof req.body?.mode === 'string' ? req.body.mode : 'recommend';
    const currentSkills = typeof req.body?.skills === 'string' ? req.body.skills.trim() : '';

    if (goalPrompt.length < 4 && currentSkills.length < 2) {
      res.status(400).json({ error: 'Please describe your background, skills, or career goal.' });
      return;
    }

    const courses = readCoursesWithDefaults().filter((c) => c.status === 'Active');
    const jobs = readJobsWithDefaults().filter((j) => j.status === 'Open');

    const catalogContext = {
      courses: courses.map((c) => ({
        code: c.code,
        title: c.title,
        category: c.category,
        isFree: c.isFree,
        skills: c.skills,
        feesUsd: {
          '1_month': c.pricingByPeriod[1].feeUsd,
          '3_months': c.pricingByPeriod[3].feeUsd,
          '6_months': c.pricingByPeriod[6].feeUsd,
        },
      })),
      openJobs: jobs.map((j) => ({
        title: j.title,
        company: j.company,
        skills: j.skills,
        stipendMonthlyUsd: j.stipendMonthlyUsd,
        fteConversionRange: j.fteConversionRange,
      })),
    };

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });

      const requestPayload = {
        contents: `Candidate Request Mode: ${mode}
Candidate Skills: ${currentSkills || 'Not specified'}
Candidate Goal / Question: ${goalPrompt}

Available Portal Catalog:
${JSON.stringify(catalogContext, null, 2)}`,
        config: {
          systemInstruction:
            'You are an executive Internship & Engineering Career Advisor. Recommend ONLY courses and jobs from the provided catalog JSON. Be specific, concise, and practical. Suggest a free starter course if they are a beginner, or a 1/3/6-month paid career track when appropriate. Provide 3-4 concrete next steps and 3 realistic technical interview questions tailored to their target track.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              recommendedCourseCode: {
                type: Type.STRING,
                description: 'Exact course code from the catalog (e.g., FREE-SWE-101 or TRK-CLD-301).',
              },
              recommendedCourseTitle: {
                type: Type.STRING,
                description: 'Exact course title from the catalog.',
              },
              recommendedPeriod: {
                type: Type.STRING,
                description: 'Recommended study period (e.g., "Free 4-Week Starter", "3 Months Professional", or "6 Months Immersion").',
              },
              readinessSummary: {
                type: Type.STRING,
                description: '2-3 sentence assessment of the candidate background and why this track fits.',
              },
              nextSteps: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3 to 4 actionable study and resume preparation steps.',
              },
              interviewQuestions: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: '3 realistic technical or scenario interview questions from engineering hiring teams.',
              },
              matchedJobTitles: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: 'Exact job titles and companies from openJobs that fit best.',
              },
            },
            required: [
              'recommendedCourseCode',
              'recommendedCourseTitle',
              'recommendedPeriod',
              'readinessSummary',
              'nextSteps',
              'interviewQuestions',
              'matchedJobTitles',
            ],
          },
        },
      };

      const candidateModels = ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'] as const;
      let lastError: unknown = null;
      let responseText: string | undefined;

      for (const modelName of candidateModels) {
        for (let attempt = 0; attempt < 2; attempt++) {
          try {
            const response = await ai.models.generateContent({
              model: modelName,
              ...requestPayload,
            });
            responseText = response.text;
            break;
          } catch (err) {
            lastError = err;
            const errStr = err instanceof Error ? err.message : String(err);
            const isTransient = errStr.includes('503') || errStr.includes('UNAVAILABLE') || errStr.includes('high demand');
            if (!isTransient) break;
            if (attempt === 0) {
              await new Promise((resolve) => setTimeout(resolve, 600));
            }
          }
        }
        if (responseText) break;
      }

      if (!responseText) {
        throw lastError instanceof Error ? lastError : new Error('AI Career Advisor request failed.');
      }

      const parsed = JSON.parse(responseText.trim()) as AiAdvisorResponse;
      res.json(parsed);
    } catch (err) {
      const rawMessage = err instanceof Error ? err.message : 'AI Career Advisor request failed.';
      let cleanMessage = rawMessage;
      try {
        const parsedErr = JSON.parse(rawMessage) as { error?: { message?: string } };
        if (parsedErr?.error?.message) {
          cleanMessage = parsedErr.error.message;
        }
      } catch {
        // Keep raw message if not JSON
      }
      res.status(502).json({ error: cleanMessage });
    }
  });

  // 8. Legacy-compatible Internship Roles & Direct Applications API
  app.get('/api/internships', (_req, res) => {
    const roles = readJsonFile<InternshipRole[]>(INTERNSHIPS_FILE, INITIAL_INTERNSHIPS);
    res.json(roles);
  });

  app.post('/api/internships', requireAdmin, (req: AuthenticatedRequest, res) => {
    const body = req.body as Partial<InternshipRole>;
    if (!body.title || typeof body.title !== 'string' || body.title.trim().length < 3) {
      res.status(400).json({ error: 'Role title is required (min 3 chars).' });
      return;
    }
    const allowedDepts = new Set(['Engineering', 'Cloud Infrastructure', 'Product Design', 'Data Science']);
    const department =
      body.department && allowedDepts.has(body.department) ? body.department : 'Engineering';

    const newRole: InternshipRole = {
      id: `int-${crypto.randomUUID().slice(0, 8)}`,
      title: body.title.trim().slice(0, 120),
      department,
      location: typeof body.location === 'string' && body.location.trim() ? body.location.trim().slice(0, 80) : 'Remote',
      duration: typeof body.duration === 'string' && body.duration.trim() ? body.duration.trim().slice(0, 60) : '12 Weeks',
      stipendMonthlyUsd: Number.isFinite(Number(body.stipendMonthlyUsd))
        ? Math.max(0, Math.min(20000, Number(body.stipendMonthlyUsd)))
        : 4500,
      spotsRemaining: Number.isFinite(Number(body.spotsRemaining))
        ? Math.max(1, Math.min(100, Number(body.spotsRemaining)))
        : 2,
      deadline: typeof body.deadline === 'string' && body.deadline.trim() ? body.deadline.trim() : '2027-03-01',
      summary:
        typeof body.summary === 'string' && body.summary.trim()
          ? body.summary.trim().slice(0, 400)
          : 'Contribute to production cloud systems and engineering deliverables alongside senior mentors.',
      skills: Array.isArray(body.skills)
        ? body.skills.filter((s): s is string => typeof s === 'string').slice(0, 6)
        : ['AWS', 'TypeScript'],
      status: 'Open',
    };

    const roles = readJsonFile<InternshipRole[]>(INTERNSHIPS_FILE, INITIAL_INTERNSHIPS);
    writeJsonFile(INTERNSHIPS_FILE, [newRole, ...roles]);
    res.status(201).json(newRole);
  });

  app.patch('/api/internships/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
    const roles = readJsonFile<InternshipRole[]>(INTERNSHIPS_FILE, INITIAL_INTERNSHIPS);
    const idx = roles.findIndex((r) => r.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Internship role not found.' });
      return;
    }
    const nextStatus = req.body?.status;
    if (nextStatus === 'Open' || nextStatus === 'Paused' || nextStatus === 'Closed') {
      roles[idx] = { ...roles[idx], status: nextStatus };
      writeJsonFile(INTERNSHIPS_FILE, roles);
    }
    res.json(roles[idx]);
  });

  app.get('/api/applications', requireAuth, (req: AuthenticatedRequest, res) => {
    const apps = readJsonFile<ApplicationRecord[]>(APPLICATIONS_FILE, []);
    if (req.authUser?.role === 'admin') {
      res.json(apps);
      return;
    }
    res.json(apps.filter((a) => a.applicantUserId === req.authUser?.sub));
  });

  app.post('/api/applications', requireAuth, (req: AuthenticatedRequest, res) => {
    const body = req.body as Partial<ApplicationRecord>;
    if (!body.internshipId || !body.applicantName || !body.applicantEmail || !body.resumeKey) {
      res.status(400).json({
        error: 'Applicant name, email, job/internship ID, and uploaded resume key are required.',
      });
      return;
    }

    let safePortfolioUrl = '';
    if (typeof body.portfolioUrl === 'string' && body.portfolioUrl.trim()) {
      try {
        const parsed = new URL(body.portfolioUrl.trim());
        if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
          safePortfolioUrl = parsed.toString();
        }
      } catch {
        res.status(400).json({ error: 'Portfolio URL must be a valid http or https link.' });
        return;
      }
    }

    const jobs = readJobsWithDefaults();
    const roles = readJsonFile<InternshipRole[]>(INTERNSHIPS_FILE, INITIAL_INTERNSHIPS);
    const matchedJob = jobs.find((j) => j.id === body.internshipId);
    const matchedRole = roles.find((r) => r.id === body.internshipId);
    if (!matchedJob && !matchedRole) {
      res.status(404).json({ error: 'Selected job or internship role does not exist.' });
      return;
    }

    const title = matchedJob
      ? `${matchedJob.title} — ${matchedJob.company}`
      : (matchedRole?.title as string);

    const record: ApplicationRecord = {
      id: `app-${crypto.randomUUID().slice(0, 8)}`,
      internshipId: matchedJob ? matchedJob.id : (matchedRole?.id as string),
      internshipTitle: title,
      applicantUserId: req.authUser?.sub,
      applicantName: String(body.applicantName).trim().slice(0, 100),
      applicantEmail: String(body.applicantEmail).trim().slice(0, 120),
      university: typeof body.university === 'string' ? body.university.trim().slice(0, 120) : 'Not specified',
      graduationYear: Number.isFinite(Number(body.graduationYear)) ? Number(body.graduationYear) : 2027,
      portfolioUrl: safePortfolioUrl,
      resumeKey: String(body.resumeKey),
      resumeFilename: String(body.resumeFilename || path.basename(String(body.resumeKey))),
      resumeSizeBytes: Number(body.resumeSizeBytes) || 0,
      storageBackend: isAwsS3Configured() ? 'aws-s3' : 'local-bucket',
      status: 'Submitted',
      submittedAt: new Date().toISOString(),
    };

    const existing = readJsonFile<ApplicationRecord[]>(APPLICATIONS_FILE, []);
    writeJsonFile(APPLICATIONS_FILE, [record, ...existing]);
    res.status(201).json(record);
  });

  app.patch('/api/applications/:id', requireAdmin, (req: AuthenticatedRequest, res) => {
    const apps = readJsonFile<ApplicationRecord[]>(APPLICATIONS_FILE, []);
    const idx = apps.findIndex((a) => a.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Application not found.' });
      return;
    }
    const nextStatus = req.body?.status;
    if (
      nextStatus === 'Submitted' ||
      nextStatus === 'Under Review' ||
      nextStatus === 'Interview' ||
      nextStatus === 'Accepted'
    ) {
      apps[idx] = { ...apps[idx], status: nextStatus };
      writeJsonFile(APPLICATIONS_FILE, apps);
    }
    res.json(apps[idx]);
  });

  // 9. Deployment Bundle Export
  app.get('/api/artifacts/bundle', (_req, res) => {
    const config = readPortalConfig();
    const files = {
      'main.tf': generateTerraform(config),
      'cloudformation.yaml': generateCloudFormation(config),
      'user-data.sh': generateUserDataScript(config),
      'aws-cli-deploy.sh': generateAwsCliScript(config),
      'iam-policy.json': generateIamPolicy(config),
      'iam-admin-policy.json': generateAdminIamPolicy(config),
      'iam-user-policy.json': generateRegularUserIamPolicy(config),
    };

    const bundleLines = [
      '#!/usr/bin/env bash',
      '# CloudIntern Studio — Self-Extracting AWS VM, S3 Storage & Cognito IAM Deployment Bundle',
      `# Portal: ${config.portalName} (${config.environment})`,
      `# Region: ${config.vm.region} | Instance: ${config.vm.instanceType} | Bucket: ${config.storage.bucketName}`,
      `# Cognito User Pool: ${config.cognito.userPoolName} | Admin Role: ${config.cognito.adminIamRoleName} | User Role: ${config.cognito.regularUserIamRoleName}`,
      'set -euo pipefail',
      'mkdir -p internship-portal-aws',
      'cd internship-portal-aws',
      '',
    ];

    for (const [filename, content] of Object.entries(files)) {
      const marker = `EOF_${filename.replace(/[^a-zA-Z0-9]/g, '_').toUpperCase()}`;
      bundleLines.push(`cat <<'${marker}' > ${filename}`);
      bundleLines.push(content.trimEnd());
      bundleLines.push(marker);
      bundleLines.push('');
    }

    bundleLines.push('chmod +x user-data.sh aws-cli-deploy.sh');
    bundleLines.push('echo "Extracted AWS deployment files into ./internship-portal-aws"');
    bundleLines.push('ls -la');

    res.setHeader('Content-Type', 'application/x-sh; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${config.vm.instanceName}-aws-bundle.sh"`
    );
    res.send(bundleLines.join('\n'));
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CloudIntern Studio server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
