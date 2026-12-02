/**
 * Prefixes the site base to root-relative `href` and `src` attributes in Markdown,
 * so `[Routing](/routing)` points at `<base>/routing`.
 *
 * @param {{ base: string }} options
 */
export default function rehypeBaseLinks({ base }) {
    const prefix = base.replace(/\/+$/, "");

    /** @param {unknown} url */
    const withBase = (url) => {
        if (typeof url !== "string" || !prefix || !url.startsWith("/") || url.startsWith("//")) {
            return url;
        }
        if (url === prefix || url.startsWith(`${prefix}/`) || url.startsWith(`${prefix}#`)) {
            return url;
        }
        return `${prefix}${url}`;
    };

    /** @param {any} node */
    const visit = (node) => {
        if (node.type === "element" && node.properties) {
            for (const attribute of ["href", "src"]) {
                if (attribute in node.properties) {
                    node.properties[attribute] = withBase(node.properties[attribute]);
                }
            }
        } else if (node.type === "raw" && typeof node.value === "string") {
            node.value = node.value.replace(
                /\b(href|src)=(["'])(\/[^"']*)\2/g,
                (_, attribute, quote, url) => `${attribute}=${quote}${withBase(url)}${quote}`,
            );
        }
        node.children?.forEach(visit);
    };

    return (/** @type {any} */ tree) => visit(tree);
}
