import './index.css';
import { jsPDF } from 'jspdf';
import { deleteApp, initializeApp } from 'firebase/app';
import {
  createUserWithEmailAndPassword,
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  sendPasswordResetEmail,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  onSnapshot,
  query,
  setDoc,
  where,
  type Unsubscribe,
} from 'firebase/firestore';
import {
  auth,
  BOOTSTRAPPED_ADMIN_EMAILS,
  db,
  firebaseConfig,
  googleAuthProvider,
  handleFirestoreError,
  OperationType,
} from './lib/firebase.ts';

interface UserProfile {
  uid: string;
  email: string;
  name: string;
  role: 'Admin' | 'Sub-Admin / Cashier' | 'Cashier' | 'Accountant' | 'Inventory Officer';
  status: 'Active' | 'Inactive' | 'Pending';
  updatedAt: string;
}

interface QueryFilter {
  field: string;
  value: unknown;
}

declare global {
  interface Window {
    firebaseAuth: typeof auth;
    signInWithGoogle: () => Promise<{
      user: User;
      profile: UserProfile;
      pendingApproval?: boolean;
      message?: string;
    }>;
    signOutFirebase: () => Promise<void>;
    sendFirebasePasswordReset: (email: string) => Promise<void>;
    firebaseAuthHelpers: {
      signUpWithEmail: (email: string, password: string) => Promise<User>;
    };
    saveDocumentToFirestore: (
      collectionName: string,
      docId: string,
      data: Record<string, unknown>,
      options?: { merge?: boolean }
    ) => Promise<void>;
    deleteDocumentFromFirestore: (
      collectionName: string,
      docId: string
    ) => Promise<void>;
    fetchDocumentFromFirestore: (
      collectionName: string,
      docId: string
    ) => Promise<Record<string, unknown> | null>;
    fetchCollectionFromFirestore: (
      collectionName: string
    ) => Promise<Array<Record<string, unknown>>>;
    listenCollectionFromFirestore: (
      collectionName: string,
      callback: (docs: Array<Record<string, unknown>>) => void,
      filter?: QueryFilter
    ) => Unsubscribe;
    listenDocumentFromFirestore: (
      collectionName: string,
      docId: string,
      callback: (docData: Record<string, unknown> | null) => void
    ) => Unsubscribe;
    deleteFileFromFirebaseStorage: (storagePath: string) => Promise<void>;
    getGoogleWorkspaceAccessToken: () => string | null;
    clearGoogleWorkspaceAccessToken: () => void;
    connectGoogleWorkspace: () => Promise<{
      user: User;
      accessToken: string;
      profile: UserProfile;
      pendingApproval?: boolean;
      message?: string;
    }>;
    onFirebaseAuthReady?: (user: User, profile: UserProfile) => void;
    onFirebaseAuthSignedOut?: () => void;
    onWorkspaceAuthChanged?: (connected: boolean, user: User | null) => void;
    GrandExportJsPDF?: typeof jsPDF;
  }
}

let cachedWorkspaceAccessToken: string | null = null;
let isWorkspaceSignInInProgress = false;

function sanitizeForFirestore<T>(input: T, isRoot = true): T {
  if (Array.isArray(input)) {
    return input
      .filter((item) => item !== undefined)
      .map((item) => sanitizeForFirestore(item, false)) as unknown as T;
  }
  if (input && typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
      if (value === undefined) continue;
      if (isRoot && key === '_docId') continue;
      out[key] = sanitizeForFirestore(value, false);
    }
    return out as T;
  }
  return input;
}

interface BackendSessionResult {
  ok: boolean;
  status: number;
  data: {
    token?: string;
    pendingApproval?: boolean;
    error?: string;
    user?: {
      role?: UserProfile['role'];
      status?: UserProfile['status'];
    };
  } | null;
}

async function syncBackendFirebaseSession(user: User): Promise<BackendSessionResult> {
  try {
    const idToken = await user.getIdToken();
    const res = await fetch('/api/auth/firebase-session', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
    });
    const payload = (await res.json().catch(() => null)) as BackendSessionResult['data'];
    if (res.ok && payload?.token) {
      localStorage.setItem('grandexport_auth_token', payload.token);
      return { ok: true, status: res.status, data: payload };
    }
    if (res.status === 403 || res.status === 401) {
      localStorage.removeItem('grandexport_auth_token');
    }
    return { ok: res.ok, status: res.status, data: payload };
  } catch {
    return { ok: false, status: 0, data: null };
  }
}

async function ensureUserProfile(user: User): Promise<UserProfile> {
  const email = (user.email || '').trim().slice(0, 150);
  const lowerEmail = email.toLowerCase();
  const isBootAdmin = BOOTSTRAPPED_ADMIN_EMAILS.includes(lowerEmail);
  const userDocRef = doc(db, 'users', user.uid);

  let existingData: Partial<UserProfile> | null = null;
  try {
    const snap = await getDoc(userDocRef);
    if (snap.exists()) {
      existingData = snap.data() as Partial<UserProfile>;
    }
  } catch (err) {
    console.warn('Could not read existing user profile:', err);
  }

  const validRoles: UserProfile['role'][] = [
    'Admin',
    'Sub-Admin / Cashier',
    'Cashier',
    'Accountant',
    'Inventory Officer',
  ];

  const resolvedRole: UserProfile['role'] = isBootAdmin
    ? 'Admin'
    : existingData?.role && validRoles.includes(existingData.role)
      ? existingData.role
      : 'Cashier';

  const resolvedStatus: UserProfile['status'] = isBootAdmin
    ? 'Active'
    : existingData?.status === 'Active' || existingData?.status === 'Inactive' || existingData?.status === 'Pending'
      ? existingData.status
      : 'Pending';

  const profile: UserProfile = {
    uid: user.uid,
    email,
    name: (user.displayName || existingData?.name || email || 'Staff Member').slice(0, 120),
    role: resolvedRole,
    status: resolvedStatus,
    updatedAt: new Date().toISOString().slice(0, 50),
  };

  if (user.emailVerified) {
    try {
      if (!existingData) {
        await setDoc(userDocRef, profile);
      } else if (
        existingData.name !== profile.name ||
        (isBootAdmin && existingData.role !== 'Admin')
      ) {
        await setDoc(
          userDocRef,
          {
            uid: profile.uid,
            email: profile.email,
            name: profile.name,
            role: profile.role,
            status: profile.status,
            updatedAt: profile.updatedAt,
          },
          { merge: true }
        );
      }
    } catch (err) {
      console.warn('User profile sync notice:', err);
    }
  }

  return profile;
}

window.firebaseAuth = auth;
window.GrandExportJsPDF = jsPDF;

window.getGoogleWorkspaceAccessToken = () => cachedWorkspaceAccessToken;

window.clearGoogleWorkspaceAccessToken = () => {
  cachedWorkspaceAccessToken = null;
  if (typeof window.onWorkspaceAuthChanged === 'function') {
    window.onWorkspaceAuthChanged(false, auth.currentUser);
  }
};

window.signInWithGoogle = async () => {
  isWorkspaceSignInInProgress = true;
  try {
    const result = await signInWithPopup(auth, googleAuthProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    cachedWorkspaceAccessToken = credential?.accessToken || null;

    const profile = await ensureUserProfile(result.user);
    const backendRes = await syncBackendFirebaseSession(result.user);
    const lowerEmail = (result.user.email || '').toLowerCase();
    const isBootAdmin = BOOTSTRAPPED_ADMIN_EMAILS.includes(lowerEmail);

    if (backendRes.ok && backendRes.data?.user) {
      if (backendRes.data.user.role) profile.role = backendRes.data.user.role;
      if (backendRes.data.user.status) profile.status = backendRes.data.user.status;
    }

    const effectiveStatus = isBootAdmin
      ? 'Active'
      : backendRes.status !== 0
        ? (backendRes.data?.user?.status || (backendRes.ok ? 'Active' : 'Pending'))
        : profile.status;

    if (effectiveStatus !== 'Active') {
      cachedWorkspaceAccessToken = null;
      await signOut(auth).catch(() => {});
      if (typeof window.onWorkspaceAuthChanged === 'function') {
        window.onWorkspaceAuthChanged(false, null);
      }
      return {
        user: result.user,
        profile: { ...profile, status: effectiveStatus },
        pendingApproval: effectiveStatus === 'Pending' || Boolean(backendRes.data?.pendingApproval),
        message:
          backendRes.data?.error ||
          (effectiveStatus === 'Inactive'
            ? 'This account is inactive. Please contact the Administrator.'
            : 'Your Google account access request has been sent to the Administrator for approval.'),
      };
    }

    if (typeof window.onWorkspaceAuthChanged === 'function') {
      window.onWorkspaceAuthChanged(Boolean(cachedWorkspaceAccessToken), result.user);
    }

    return { user: result.user, profile };
  } finally {
    isWorkspaceSignInInProgress = false;
  }
};

window.connectGoogleWorkspace = async () => {
  isWorkspaceSignInInProgress = true;
  try {
    const result = await signInWithPopup(auth, googleAuthProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Failed to obtain Google Workspace access token. Please try signing in again.');
    }

    const profile = await ensureUserProfile(result.user);
    const backendRes = await syncBackendFirebaseSession(result.user);
    const lowerEmail = (result.user.email || '').toLowerCase();
    const isBootAdmin = BOOTSTRAPPED_ADMIN_EMAILS.includes(lowerEmail);

    if (backendRes.ok && backendRes.data?.user) {
      if (backendRes.data.user.role) profile.role = backendRes.data.user.role;
      if (backendRes.data.user.status) profile.status = backendRes.data.user.status;
    }

    const effectiveStatus = isBootAdmin
      ? 'Active'
      : backendRes.status !== 0
        ? (backendRes.data?.user?.status || (backendRes.ok ? 'Active' : 'Pending'))
        : profile.status;

    if (effectiveStatus !== 'Active') {
      cachedWorkspaceAccessToken = null;
      await signOut(auth).catch(() => {});
      if (typeof window.onWorkspaceAuthChanged === 'function') {
        window.onWorkspaceAuthChanged(false, null);
      }
      return {
        user: result.user,
        accessToken: '',
        profile: { ...profile, status: effectiveStatus },
        pendingApproval: effectiveStatus === 'Pending' || Boolean(backendRes.data?.pendingApproval),
        message:
          backendRes.data?.error ||
          (effectiveStatus === 'Inactive'
            ? 'This account is inactive. Please contact the Administrator.'
            : 'Your Google account access request has been sent to the Administrator for approval.'),
      };
    }

    const accessToken = credential.accessToken;
    cachedWorkspaceAccessToken = accessToken;
    if (typeof window.onWorkspaceAuthChanged === 'function') {
      window.onWorkspaceAuthChanged(true, result.user);
    }

    return {
      user: result.user,
      accessToken,
      profile,
    };
  } finally {
    isWorkspaceSignInInProgress = false;
  }
};

window.signOutFirebase = async () => {
  cachedWorkspaceAccessToken = null;
  await signOut(auth);
  if (typeof window.onWorkspaceAuthChanged === 'function') {
    window.onWorkspaceAuthChanged(false, null);
  }
  try {
    await fetch('/api/auth/logout', { method: 'POST' });
  } catch {
    // Ignore network failures during sign-out cleanup
  }
};

window.sendFirebasePasswordReset = async (email: string) => {
  await sendPasswordResetEmail(auth, email);
};

window.firebaseAuthHelpers = {
  signUpWithEmail: async (email: string, password: string) => {
    const secondaryName = `staff-provision-${Date.now()}`;
    const secondaryApp = initializeApp(firebaseConfig, secondaryName);
    const secondaryAuth = getAuth(secondaryApp);
    try {
      const cred = await createUserWithEmailAndPassword(secondaryAuth, email, password);
      return cred.user;
    } finally {
      await signOut(secondaryAuth).catch(() => {});
      await deleteApp(secondaryApp).catch(() => {});
    }
  },
};

window.saveDocumentToFirestore = async (
  collectionName: string,
  docId: string,
  data: Record<string, unknown>,
  options?: { merge?: boolean }
) => {
  const cleanId = String(docId || '').trim();
  const path = `${collectionName}/${cleanId}`;
  try {
    const sanitized = sanitizeForFirestore(data, true);
    const shouldMerge = options?.merge !== false;
    await setDoc(doc(db, collectionName, cleanId), sanitized, { merge: shouldMerge });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
};

window.deleteDocumentFromFirestore = async (collectionName: string, docId: string) => {
  const cleanId = String(docId || '').trim();
  const path = `${collectionName}/${cleanId}`;
  try {
    await deleteDoc(doc(db, collectionName, cleanId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
};

window.fetchDocumentFromFirestore = async (collectionName: string, docId: string) => {
  const cleanId = String(docId || '').trim();
  const path = `${collectionName}/${cleanId}`;
  try {
    const snap = await getDoc(doc(db, collectionName, cleanId));
    if (!snap.exists()) return null;
    return { ...snap.data(), _docId: snap.id };
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
};

window.fetchCollectionFromFirestore = async (collectionName: string) => {
  try {
    const snap = await getDocs(collection(db, collectionName));
    return snap.docs.map((d) => ({ ...d.data(), _docId: d.id }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, collectionName);
  }
};

window.listenCollectionFromFirestore = (
  collectionName: string,
  callback: (docs: Array<Record<string, unknown>>) => void,
  filter?: QueryFilter
) => {
  const colRef = collection(db, collectionName);
  const target =
    filter && filter.field && filter.value !== undefined
      ? query(colRef, where(filter.field, '==', filter.value))
      : colRef;

  return onSnapshot(
    target,
    (snap) => {
      const docs = snap.docs.map((d) => ({ ...d.data(), _docId: d.id }));
      callback(docs);
    },
    (error) => {
      handleFirestoreError(error, OperationType.LIST, collectionName);
    }
  );
};

window.listenDocumentFromFirestore = (
  collectionName: string,
  docId: string,
  callback: (docData: Record<string, unknown> | null) => void
) => {
  const cleanId = String(docId || '').trim();
  const path = `${collectionName}/${cleanId}`;
  return onSnapshot(
    doc(db, collectionName, cleanId),
    (snap) => {
      callback(snap.exists() ? { ...snap.data(), _docId: snap.id } : null);
    },
    (error) => {
      handleFirestoreError(error, OperationType.GET, path);
    }
  );
};

window.deleteFileFromFirebaseStorage = async (_storagePath: string) => {
  return Promise.resolve();
};

onAuthStateChanged(auth, async (user) => {
  if (user) {
    const profile = await ensureUserProfile(user);
    const backendRes = await syncBackendFirebaseSession(user);
    const lowerEmail = (user.email || '').toLowerCase();
    const isBootAdmin = BOOTSTRAPPED_ADMIN_EMAILS.includes(lowerEmail);

    if (backendRes.ok && backendRes.data?.user) {
      if (backendRes.data.user.role) profile.role = backendRes.data.user.role;
      if (backendRes.data.user.status) profile.status = backendRes.data.user.status;
    }

    const effectiveStatus = isBootAdmin
      ? 'Active'
      : backendRes.status !== 0
        ? (backendRes.data?.user?.status || (backendRes.ok ? 'Active' : 'Pending'))
        : profile.status;

    if (effectiveStatus === 'Active') {
      if (!cachedWorkspaceAccessToken && !isWorkspaceSignInInProgress) {
        cachedWorkspaceAccessToken = null;
        if (typeof window.onWorkspaceAuthChanged === 'function') {
          window.onWorkspaceAuthChanged(false, user);
        }
      }
      if (typeof window.onFirebaseAuthReady === 'function') {
        window.onFirebaseAuthReady(user, { ...profile, status: 'Active' });
      }
    } else {
      cachedWorkspaceAccessToken = null;
      if (typeof window.onWorkspaceAuthChanged === 'function') {
        window.onWorkspaceAuthChanged(false, null);
      }
      if (typeof window.onFirebaseAuthSignedOut === 'function') {
        window.onFirebaseAuthSignedOut();
      }
    }
  } else {
    cachedWorkspaceAccessToken = null;
    if (typeof window.onWorkspaceAuthChanged === 'function') {
      window.onWorkspaceAuthChanged(false, null);
    }
    if (typeof window.onFirebaseAuthSignedOut === 'function') {
      window.onFirebaseAuthSignedOut();
    }
  }
});
