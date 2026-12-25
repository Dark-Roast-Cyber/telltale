use rune::{AppSpec, Cx, El, col, text};
struct S;
fn view(_: &S, cx: &mut Cx<S>) -> El {
    let k = rune_kit::Kit::neutral(cx.system_dark());
    col().w_full().h_full().center().fill(k.c.layer_01).child(text("Telltale").font(k.ty.body_medium).color(k.c.text_base))
}
fn main() { rune::App::new(AppSpec::new("Telltale", (1080.0, 720.0), || S, view)).run(); }
