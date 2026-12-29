import { NextRequest, NextResponse } from 'next/server';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const flaskHost = process.env.FLASK_HOST || 'localhost';
  const cookie = request.headers.get('cookie');

  try {
    const upstream = await fetch(`http://${flaskHost}:5100/f-api/v1/auth/session`, {
      headers: cookie ? { cookie } : {},
      cache: 'no-store',
      redirect: 'manual',
    });
    const responseHeaders = new Headers({ 'Cache-Control': 'no-store' });
    for (const setCookie of upstream.headers.getSetCookie()) {
      responseHeaders.append('Set-Cookie', setCookie);
    }
    const data = await upstream.json().catch(() => ({}));
    if (!upstream.ok) {
      return NextResponse.json(data, { status: upstream.status, headers: responseHeaders });
    }
    if (typeof data.token !== 'string' || typeof data.user?.sub !== 'string') {
      return NextResponse.json({ error: 'Invalid session response from authentication service.' }, {
        status: 502,
        headers: responseHeaders,
      });
    }
    return NextResponse.json({
      user: data.user,
      idToken: data.token,
      accessToken: data.token,
    }, { headers: responseHeaders });
  } catch {
    return NextResponse.json({ error: 'Authentication service is unavailable.' }, {
      status: 503,
      headers: { 'Cache-Control': 'no-store' },
    });
  }
}
