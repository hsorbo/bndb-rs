//! Assembling a function's prototype out of the pieces the file stores.

use serde_json::{json, Value};
use std::collections::HashMap;

use crate::ctype::TypePrinter;

pub struct Registers {
    by_arch: HashMap<String, HashMap<i64, String>>,
}

impl Registers {
    pub fn parse(translation: &Value) -> Self {
        let mut by_arch = HashMap::new();
        if let Some(archs) = translation.as_object() {
            for (arch, tables) in archs {
                let mut regs = HashMap::new();
                if let Some(map) = tables.get("reg").and_then(Value::as_object) {
                    for (name, id) in map {
                        if let Some(id) = id.as_i64() {
                            regs.insert(id, name.clone());
                        }
                    }
                }
                by_arch.insert(arch.clone(), regs);
            }
        }
        Self { by_arch }
    }

    pub fn name(&self, arch: &str, id: i64) -> Option<&str> {
        self.by_arch.get(arch)?.get(&id).map(String::as_str)
    }
}

#[derive(PartialEq, Eq, Hash, Clone)]
struct VarKey {
    source: String,
    index: i64,
    storage: i64,
}

impl VarKey {
    fn of(v: &Value) -> Option<Self> {
        Some(Self {
            source: v.get("type")?.as_str()?.to_string(),
            index: v.get("index").and_then(Value::as_i64).unwrap_or(0),
            storage: v.get("storage").and_then(Value::as_i64).unwrap_or(0),
        })
    }
}

pub fn render(
    printer: &TypePrinter,
    regs: &Registers,
    analysis: &Value,
    platform: &str,
) -> Option<String> {
    describe(printer, regs, analysis, platform).map(|p| p.text)
}

pub fn describe(
    printer: &TypePrinter,
    regs: &Registers,
    analysis: &Value,
    platform: &str,
) -> Option<Prototype> {
    let info = analysis.get("type_info")?;
    let arch = info.get("arch").and_then(Value::as_str).unwrap_or(platform);

    let mut vars: HashMap<VarKey, &Value> = HashMap::new();
    if let Some(list) = analysis
        .get("auto_vars")
        .and_then(|v| v.get("list"))
        .and_then(Value::as_array)
    {
        for v in list {
            if let Some(key) = v.get("var").and_then(VarKey::of) {
                vars.insert(key, v);
            }
        }
    }

    let default_int = json!({"type": "int", "width": 4, "sign": true});
    let mut rendered: Vec<String> = Vec::new();
    let mut annotated = false;
    let mut next_arg_register = 0i64;
    for p in parameter_vars(info) {
        let Some(key) = VarKey::of(p) else { continue };
        let var = vars.get(&key);
        let name = var
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let ty = var.and_then(|v| v.get("type")).unwrap_or(&default_int);
        annotated |= !is_auto_parameter_name(name) || printer.references_named_type(ty);

        let mut text = printer.decl(ty, name);
        if !is_default_location(&key, ty, &mut next_arg_register) {
            text.push_str(" @ ");
            text.push_str(&location_name(regs, arch, &key));
        }
        rendered.push(text);
    }
    if info
        .get("variable_arguments")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        rendered.push("...".into());
    }

    let ret = info.get("return_type").cloned().unwrap_or(json!({"type": "void"}));
    annotated |= printer.references_named_type(&ret);
    let mut out = printer.decl_split(&ret, &format!("({})", rendered.join(", ")));
    if !info.get("returns").and_then(Value::as_bool).unwrap_or(true) {
        out.push_str(" __noreturn");
    }
    if info.get("pure").and_then(Value::as_bool).unwrap_or(false) {
        out.push_str(" __pure");
    }
    Some(Prototype { text: out, annotated })
}

fn parameter_vars(info: &Value) -> Vec<&Value> {
    if let Some(params) = info.get("parameters").and_then(Value::as_array) {
        return params.iter().collect();
    }
    info.get("parameter_locations")
        .and_then(Value::as_array)
        .map(|locations| {
            locations
                .iter()
                .filter_map(|p| {
                    p.get("components")
                        .and_then(Value::as_array)
                        .and_then(|c| c.first())
                        .and_then(|c| c.get("var"))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub struct Prototype {
    pub text: String,
    pub annotated: bool,
}

fn is_auto_parameter_name(name: &str) -> bool {
    let auto_numbered = |rest: &str, radix: u32| {
        !rest.is_empty() && rest.chars().all(|c| c.is_digit(radix))
    };
    match name {
        "" => true,
        _ if name.starts_with("__saved_") => true,
        _ => match name.strip_prefix("arg_") {
            Some(rest) => auto_numbered(rest, 16),
            None => name.strip_prefix("arg").is_some_and(|r| auto_numbered(r, 10)),
        },
    }
}

fn is_default_location(key: &VarKey, ty: &Value, next_arg_register: &mut i64) -> bool {
    const ARG_REGISTERS: i64 = 4;
    if key.source == "stack" {
        return true;
    }
    let is_float = ty.get("type").and_then(Value::as_str) == Some("float");
    if key.source == "reg"
        && !is_float
        && key.index == 0
        && *next_arg_register < ARG_REGISTERS
        && key.storage == *next_arg_register
    {
        *next_arg_register += 1;
        return true;
    }
    false
}

fn location_name(regs: &Registers, arch: &str, key: &VarKey) -> String {
    match key.source.as_str() {
        "reg" => regs
            .name(arch, key.storage)
            .map(str::to_string)
            .unwrap_or_else(|| format!("reg{}", key.storage)),
        _ if key.storage < 0 => format!("-{:#x}", -key.storage),
        _ => format!("{:#x}", key.storage),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctype::TypePrinter;

    fn regs() -> Registers {
        Registers::parse(&json!({"thumb2": {"reg": {"r0": 0, "r4": 4, "q0": 80}}}))
    }

    fn analysis(info: Value, vars: Value) -> Value {
        json!({"type_info": info, "auto_vars": {"list": vars}})
    }

    #[test]
    fn no_parameters_and_no_return() {
        let p = TypePrinter::new(&[]);
        let a = analysis(
            json!({"return_type": {"type": "void"}, "parameters": [], "returns": true}),
            json!([]),
        );
        assert_eq!(render(&p, &regs(), &a, "thumb2").unwrap(), "void()");
    }

    #[test]
    fn not_returning_and_pure_are_suffixes() {
        let p = TypePrinter::new(&[]);
        let a = analysis(
            json!({"return_type": {"type": "void"}, "parameters": [], "returns": false}),
            json!([]),
        );
        assert_eq!(render(&p, &regs(), &a, "thumb2").unwrap(), "void() __noreturn");
        let a = analysis(
            json!({"return_type": {"type": "void"}, "parameters": [], "returns": true,
                   "pure": true}),
            json!([]),
        );
        assert_eq!(render(&p, &regs(), &a, "thumb2").unwrap(), "void() __pure");
    }

    #[test]
    fn a_parameter_with_no_variable_keeps_its_slot_but_loses_its_name() {
        let p = TypePrinter::new(&[]);
        let a = analysis(
            json!({"return_type": {"type": "int", "width": 4, "sign": true},
                   "parameters": [{"type": "reg", "index": 0, "storage": 0},
                                  {"type": "reg", "index": 0, "storage": 1}],
                   "returns": true}),
            json!([{"var": {"type": "reg", "index": 0, "storage": 1}, "name": "arg2",
                    "type": {"type": "int", "width": 4, "sign": true}}]),
        );
        assert_eq!(
            render(&p, &regs(), &a, "thumb2").unwrap(),
            "int32_t(int32_t, int32_t arg2)"
        );
    }

    #[test]
    fn an_out_of_order_register_is_spelled_out() {
        let p = TypePrinter::new(&[]);
        let a = analysis(
            json!({"return_type": {"type": "void"},
                   "parameters": [{"type": "reg", "index": 0, "storage": 4}],
                   "returns": true}),
            json!([{"var": {"type": "reg", "index": 0, "storage": 4}, "name": "arg1",
                    "type": {"type": "int", "width": 4, "sign": true}}]),
        );
        assert_eq!(render(&p, &regs(), &a, "thumb2").unwrap(), "void(int32_t arg1 @ r4)");
    }

    #[test]
    fn a_float_in_an_argument_register_is_still_spelled_out() {
        let p = TypePrinter::new(&[]);
        let a = analysis(
            json!({"return_type": {"type": "void"},
                   "parameters": [{"type": "reg", "index": 0, "storage": 0}],
                   "returns": true}),
            json!([{"var": {"type": "reg", "index": 0, "storage": 0}, "name": "x",
                    "type": {"type": "float", "width": 4}}]),
        );
        assert_eq!(render(&p, &regs(), &a, "thumb2").unwrap(), "void(float x @ r0)");
    }

    #[test]
    fn a_stack_parameter_is_never_spelled_out() {
        let p = TypePrinter::new(&[]);
        let a = analysis(
            json!({"return_type": {"type": "void"},
                   "parameters": [{"type": "stack", "index": 0, "storage": 4}],
                   "returns": true}),
            json!([{"var": {"type": "stack", "index": 0, "storage": 4}, "name": "x",
                    "type": {"type": "float", "width": 4}}]),
        );
        assert_eq!(render(&p, &regs(), &a, "thumb2").unwrap(), "void(float x)");
    }
}
