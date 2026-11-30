from django.http import HttpResponse
from django.utils.deprecation import MiddlewareMixin
from django.urls import resolve, Resolver404
from core.models import AuthToken, User


class CorsMiddleware(MiddlewareMixin):
    """
    Robust CORS middleware to allow single-page apps (React, Next.js, Vue, Vite),
    Vercel deployments, and mobile applications to communicate seamlessly with this backend.
    
    Prevents browser 'Network Error' caused by:
    - Wildcard origin with credentials violation
    - Strict header restrictions during preflight OPTIONS
    - Missing expose headers
    """

    def _apply_cors_headers(self, request, response):
        origin = request.headers.get('Origin') or request.META.get('HTTP_ORIGIN')
        if origin:
            response['Access-Control-Allow-Origin'] = origin
            response['Access-Control-Allow-Credentials'] = 'true'
        else:
            response['Access-Control-Allow-Origin'] = '*'

        response['Access-Control-Allow-Methods'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD'

        # Allow all headers requested by the client during preflight or standard requests
        req_headers = (
            request.headers.get('Access-Control-Request-Headers') or
            request.META.get('HTTP_ACCESS_CONTROL_REQUEST_HEADERS')
        )
        if req_headers:
            response['Access-Control-Allow-Headers'] = req_headers
        else:
            response['Access-Control-Allow-Headers'] = (
                'Content-Type, Authorization, X-Requested-With, X-CSRFToken, '
                'Accept, Origin, Cache-Control, Pragma, Expires, User-Agent, X-User-Email, X-User-Id'
            )

        response['Access-Control-Expose-Headers'] = 'Content-Type, Authorization, X-CSRFToken, Location, X-Total-Count'
        response['Access-Control-Max-Age'] = '86400'
        return response

    def process_request(self, request):
        if request.method == 'OPTIONS':
            response = HttpResponse(status=200)
            return self._apply_cors_headers(request, response)
        return None

    def process_response(self, request, response):
        return self._apply_cors_headers(request, response)


class SlashNormalizeMiddleware(MiddlewareMixin):
    """
    Ensures API requests sent without trailing slashes (e.g. POST /api/auth/register)
    are routed directly to the view instead of issuing a 301 Moved Permanently redirect.
    301 redirects on cross-origin POST requests break fetch/axios with a Network Error.
    """

    def process_request(self, request):
        path = request.path_info
        if not path.endswith('/') and '.' not in path.split('/')[-1]:
            try:
                if resolve(path + '/'):
                    request.path_info = path + '/'
            except Resolver404:
                pass
        return None


class TokenAuthMiddleware(MiddlewareMixin):
    """
    Middleware that parses 'Authorization: Bearer <key>' or 'Authorization: Token <key>'
    and attaches the authenticated User object to request.user.
    Also supports X-User-Email header for development flexibility.
    """

    def process_request(self, request):
        auth_header = request.headers.get('Authorization') or request.META.get('HTTP_AUTHORIZATION')
        if auth_header:
            parts = auth_header.strip().split()
            if len(parts) == 2 and parts[0].lower() in ('bearer', 'token'):
                token_key = parts[1]
                try:
                    token = AuthToken.objects.select_related('user').get(key=token_key, is_active=True)
                    if token.user.is_active:
                        request.user = token.user
                        request.auth = token
                        return None
                except AuthToken.DoesNotExist:
                    pass

        # Check X-User-Email header for development fallback
        user_email = request.headers.get('X-User-Email') or request.META.get('HTTP_X_USER_EMAIL')
        if user_email:
            user = User.objects.filter(email__iexact=user_email).first()
            if user and user.is_active:
                request.user = user
                return None

        return None
