/**
 * The database schema, loaded from the one file that defines it.
 *
 * `migrations/0000_initial.sql` is the single source of truth for the tables.
 * It is read at runtime rather than copied into the source, so the schema a
 * fresh database gets is exactly the schema the migrations would apply.
 *
 * Wrangler bundles SQL files as Text modules (its default module rules cover
 * them), and the test build does the same through esbuild's text loader.
 */
import initialSchemaSql from '../../migrations/0000_initial.sql';

/**
 * Split a SQL file into its statements.
 *
 * Line comments are removed, then the text is split on semicolons. A semicolon
 * inside a string literal would end a statement early, so quoted sections are
 * copied through untouched.
 */
export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = '';
  let inString = false;
  let inLineComment = false;

  for (let i = 0; i < sql.length; i++) {
    const char = sql[i]!;

    if (inLineComment) {
      // A comment runs to the end of the line.
      if (char === '\n') {
        inLineComment = false;
        current += char;
      }
      continue;
    }

    if (inString) {
      current += char;
      if (char === "'") {
        // Two quotes in a row are an escaped quote, not the end of the string.
        if (sql[i + 1] === "'") {
          current += sql[++i];
        } else {
          inString = false;
        }
      }
      continue;
    }

    if (char === '-' && sql[i + 1] === '-') {
      inLineComment = true;
      i++;
      continue;
    }

    if (char === "'") {
      inString = true;
      current += char;
      continue;
    }

    if (char === ';') {
      statements.push(current);
      current = '';
      continue;
    }

    current += char;
  }

  statements.push(current);

  return statements
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0);
}

/**
 * The statements that create the schema, split once when the module loads.
 *
 * The file is static, so splitting it per request would only waste work.
 */
export const schemaStatements: string[] = splitSqlStatements(initialSchemaSql);
