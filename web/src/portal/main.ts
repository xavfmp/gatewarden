/** Point d'entrée du portail des membres. Il est public : il n'importe rien des
 *  pages d'administration, sauf leur feuille de style. */
import { mount } from "svelte";
import "../app.css";
import "./portal.css";
import Portal from "./Portal.svelte";
import { language, t } from "./texts";

document.documentElement.lang = language;
document.title = t("title");
mount(Portal, { target: document.getElementById("app")! });
// Un lien d'invitation ouvert dans cet onglet ne change que le fragment.
addEventListener("hashchange", () => location.reload());
