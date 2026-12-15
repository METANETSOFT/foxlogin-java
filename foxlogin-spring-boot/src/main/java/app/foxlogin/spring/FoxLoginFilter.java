package app.foxlogin.spring;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.server.PathContainer;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.io.IOException;
import java.util.List;

/**
 * Verifies the Fox Login access token of every request and sets the claims as the request
 * attribute {@link FoxLoginAuth#CLAIMS_ATTRIBUTE} (read them with {@link FoxLoginAuth#claims} or
 * a {@link FoxUser} parameter). A request to one of the protected paths without a valid token is
 * answered with 401 (or 403 {@code requirements_pending}) and {@code {"error": {"code", "message"}}};
 * other requests always go on (like {@code optionalAuth}).
 */
public class FoxLoginFilter extends OncePerRequestFilter {

    private final FoxLoginAuth auth;
    private final List<PathPattern> protectedPaths;

    public FoxLoginFilter(FoxLoginAuth auth, List<String> protectedPaths) {
        this.auth = auth;
        PathPatternParser parser = PathPatternParser.defaultInstance;
        this.protectedPaths = protectedPaths == null ? List.of()
                : protectedPaths.stream().map(parser::parse).toList();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        boolean claims = auth.authenticate(request) != null;
        if (!claims && isProtected(request)) {
            FoxLoginAuth.writeError(response, FoxLoginAuth.errorOf(request));
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean isProtected(HttpServletRequest request) {
        if (protectedPaths.isEmpty()) {
            return false;
        }
        String uri = request.getRequestURI();
        String ctx = request.getContextPath();
        if (ctx != null && !ctx.isEmpty() && uri.startsWith(ctx)) {
            uri = uri.substring(ctx.length());
        }
        PathContainer path = PathContainer.parsePath(uri.isEmpty() ? "/" : uri);
        for (PathPattern p : protectedPaths) {
            if (p.matches(path)) {
                return true;
            }
        }
        return false;
    }
}
