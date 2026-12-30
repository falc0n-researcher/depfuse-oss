// Next.js middleware guarding /admin. Its presence is what makes the
// CVE-2025-29927 middleware authorization bypass reachable.
import { NextResponse, type NextRequest } from 'next/server';

export function middleware(req: NextRequest) {
  if (!req.cookies.get('session')) {
    return NextResponse.redirect(new URL('/login', req.url));
  }
  return NextResponse.next();
}

export const config = { matcher: '/admin/:path*' };
