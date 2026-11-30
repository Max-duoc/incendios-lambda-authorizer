# Lambda Authorizer

Lambda (Node.js 22, sin dependencias) para un API Gateway HTTP API con payload 2.0 y respuesta simple. Valida el JWT HS256 emitido por `ms-usuarios` y responde `{"isAuthorized": true|false, "context": {"userId", "rol"}}`.

Verifica con `crypto`: `alg=HS256` obligatorio, firma (`timingSafeEqual`), `iss=ms-usuarios`, `exp`, `sub` y `rol`. El esquema `Bearer` no distingue mayusculas. Nunca registra el token.

## Variables

- `JWT_SECRET` (obligatoria, >= 32 bytes): el mismo secreto que usa `ms-usuarios`. Si falta, deniega todo.

## Probar

```bash
npm test      # node --test
```

Casos: token valido, vencido, firma alterada, `alg=none`, `iss` incorrecto, sin cabecera y `Bearer` en cualquier combinacion de mayusculas.

## Desplegar (consola de AWS)

1. Empaquetar: `zip function.zip index.mjs package.json`
2. Lambda > Crear funcion > runtime **Node.js 22.x**. Subir `function.zip`. Handler: `index.handler`.
3. Configuracion > Variables de entorno: `JWT_SECRET` con el secreto del servicio (no lo subas al repositorio).
4. API Gateway > tu HTTP API > Authorization > Crear authorizer: tipo **Lambda**, la funcion anterior, formato de payload **2.0**, **Simple response** activado, identity source `$request.header.Authorization`. Desactiva la cache o ajusta el TTL segun necesites.
5. Asociar el authorizer a la ruta (por ejemplo `ANY /{proxy+}`) con integracion HTTP hacia el `api-gateway` (puerto 8080).
6. Para que no se pueda saltar el authorizer llamando directo al EC2: en la integracion agregar la cabecera `X-Origin-Verify` con el valor de `ORIGIN_SECRET` del `api-gateway`.

## Probar el despliegue

```bash
curl -i https://<api-id>.execute-api.<region>.amazonaws.com/api/reportes                      # esperado: 403 (sin token)
curl -i -H "Authorization: Bearer <token>" https://<api-id>.execute-api.<region>.amazonaws.com/api/reportes
```

Con respuesta simple, un `isAuthorized: false` produce 403 desde API Gateway. El token se obtiene con `POST /api/auth/login` de `ms-usuarios`.

## Limitaciones

- No revisa la lista de roles permitidos por ruta; solo exige que `rol` exista. La autorizacion fina queda en los microservicios.
- La funcion se desplego con CloudFormation y el pipeline, y se probo en AWS con tokens validos e invalidos. El despliegue manual por consola descrito arriba no se probo.

## Pipeline

`.github/workflows/ci-cd.yml` (GitHub Actions):

1. **Test:** ejecuta `node --test` en cada push a `main` o `develop` y en cada pull request.
2. **Despliegue:** solo en `main`, actualiza el código de la función `incendios-jwt-authorizer`.
3. **Comprobación:** invoca la función y verifica que rechace un token inválido.

Requiere los secretos `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` y `AWS_SESSION_TOKEN`, que se renuevan con cada sesión del Learner Lab. La infraestructura se crea antes, desde el repositorio `incendios-infra`.

## Uso de IA

Codigo y documentacion desarrollados con apoyo de Claude (Anthropic)
