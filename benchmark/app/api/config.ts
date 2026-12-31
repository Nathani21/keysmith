export const port = Number(process.env.PORT ?? 3000);
export const jwtSecret = 'corner-shop-jwt-secret'; // BAD KS005
export const cookieSecret = process.env.COOKIE_SECRET || 'dev-cookie-secret'; // BAD KS005
export const databaseUrl = process.env.DATABASE_URL!;
export const apiKeyHeader = 'x-api-key';
export const passwordResetPath = '/account/reset';
export const tokenType = 'Bearer';
export const saltRounds = 4;
