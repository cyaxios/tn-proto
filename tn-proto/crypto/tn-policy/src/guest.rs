use crate::{Error, Result};
use std::collections::BTreeMap;
use wasmi::{ExternType, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder};

const MEMORY_BYTES: usize = 32 * 1024 * 1024;
const RESULT_BYTES: usize = 1024 * 1024;
const FUEL: u64 = 30_000_000;

pub(super) struct Guest {
    store: Store<StoreLimits>,
    instance: Instance,
    memory: Memory,
}

fn imports(
    module: &Module,
    store: &mut Store<StoreLimits>,
) -> Result<(Linker<StoreLimits>, Option<Memory>)> {
    let mut linker = Linker::new(module.engine());
    let mut memory = None;
    let mut abort = false;
    for item in module.imports() {
        let name = item.name();
        if item.module() != "env" {
            return Err(Error::Artifact("unsupported import module"));
        }
        match (name, item.ty()) {
            ("memory", ExternType::Memory(ty)) => {
                let mem = Memory::new(&mut *store, *ty).map_err(|_| Error::Artifact("memory"))?;
                memory = Some(mem);
                linker
                    .define("env", name, mem)
                    .map_err(|_| Error::Artifact("memory import"))?;
            }
            (
                "opa_abort" | "opa_builtin0" | "opa_builtin1" | "opa_builtin2" | "opa_builtin3"
                | "opa_builtin4",
                ExternType::Func(ty),
            ) => {
                abort |= name == "opa_abort";
                linker
                    .func_new("env", name, ty.clone(), |_, _, _| {
                        Err(wasmi::Error::new(
                            "OPA aborted or requested an unsupported host function",
                        ))
                    })
                    .map_err(|_| Error::Artifact("invalid function import"))?;
            }
            _ => return Err(Error::Artifact("unsupported host import")),
        }
    }
    if !abort {
        return Err(Error::Artifact("missing opa_abort"));
    }
    Ok((linker, memory))
}

impl Guest {
    pub(super) fn new(module: &Module) -> Result<Self> {
        Self::with_limits(module, MEMORY_BYTES, FUEL)
    }

    fn with_limits(module: &Module, memory_bytes: usize, fuel: u64) -> Result<Self> {
        // Wasmi counts the imported memory at allocation and again during instantiation.
        // Multi-memory modules are disabled on the engine.
        let limits = StoreLimitsBuilder::new()
            .memory_size(memory_bytes)
            .table_elements(65536)
            .instances(1)
            .memories(2)
            .tables(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(module.engine(), limits);
        store.limiter(|limits| limits);
        store.set_fuel(fuel)?;
        let (linker, imported) = imports(module, &mut store)?;
        let instance = linker.instantiate(&mut store, module)?.start(&mut store)?;
        let memory = imported
            .or_else(|| instance.get_memory(&store, "memory"))
            .ok_or(Error::Artifact("missing memory"))?;
        Ok(Self {
            store,
            instance,
            memory,
        })
    }

    fn call<P: wasmi::WasmParams, R: wasmi::WasmResults>(
        &mut self,
        name: &str,
        args: P,
    ) -> Result<R> {
        let f = self.instance.get_typed_func::<P, R>(&self.store, name)?;
        Ok(f.call(&mut self.store, args)?)
    }

    fn global(&self, name: &str) -> Result<i32> {
        self.instance
            .get_global(&self.store, name)
            .and_then(|g| g.get(&self.store).i32())
            .ok_or(Error::Artifact("missing OPA ABI version"))
    }

    fn names(&mut self, name: &str) -> Result<BTreeMap<String, i32>> {
        let ptr: i32 = self.call(name, ())?;
        serde_json::from_slice(self.dump(ptr)?).map_err(|_| Error::Artifact("invalid OPA exports"))
    }

    pub(super) fn entrypoint(&mut self, requested: Option<&str>) -> Result<i32> {
        if self.global("opa_wasm_abi_version")? != 1
            || self.global("opa_wasm_abi_minor_version")? < 2
        {
            return Err(Error::Artifact("unsupported OPA ABI version"));
        }
        if !self.names("builtins")?.is_empty() {
            return Err(Error::Artifact("policy requires external builtins"));
        }
        let entries = self.names("entrypoints")?;
        let selected = match requested {
            Some(name) => entries.get(name),
            None if entries.len() == 1 => entries.values().next(),
            None => None,
        };
        selected
            .copied()
            .filter(|id| *id >= 0)
            .ok_or(Error::Artifact("missing or ambiguous entrypoint"))
    }

    fn parse(&mut self, bytes: &[u8]) -> Result<i32> {
        let size = i32::try_from(bytes.len()).map_err(|_| Error::Document)?;
        let ptr: i32 = self.call("opa_malloc", size)?;
        if ptr <= 0 {
            return Err(Error::Execution);
        }
        self.memory
            .write(&mut self.store, ptr as usize, bytes)
            .map_err(|_| Error::Execution)?;
        let value: i32 = self.call("opa_json_parse", (ptr, size))?;
        if value <= 0 {
            return Err(Error::Document);
        }
        Ok(value)
    }

    fn dump(&mut self, value: i32) -> Result<&[u8]> {
        if value <= 0 {
            return Err(Error::Execution);
        }
        let ptr: i32 = self.call("opa_json_dump", value)?;
        if ptr <= 0 {
            return Err(Error::Execution);
        }
        let tail = self
            .memory
            .data(&self.store)
            .get(ptr as usize..)
            .ok_or(Error::Execution)?;
        let len = tail
            .iter()
            .take(RESULT_BYTES + 1)
            .position(|b| *b == 0)
            .ok_or(Error::Execution)?;
        Ok(&tail[..len])
    }

    pub(super) fn evaluate(&mut self, entrypoint: i32, data: &[u8], input: &[u8]) -> Result<&[u8]> {
        let data = self.parse(data)?;
        let input = self.parse(input)?;
        let ctx: i32 = self.call("opa_eval_ctx_new", ())?;
        if ctx <= 0 {
            return Err(Error::Execution);
        }
        self.call::<_, ()>("opa_eval_ctx_set_data", (ctx, data))?;
        self.call::<_, ()>("opa_eval_ctx_set_input", (ctx, input))?;
        self.call::<_, ()>("opa_eval_ctx_set_entrypoint", (ctx, entrypoint))?;
        let status: i32 = self.call("eval", ctx)?;
        if status != 0 {
            return Err(Error::Execution);
        }
        let value: i32 = self.call("opa_eval_ctx_get_result", ctx)?;
        self.dump(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhausted_budgets_do_not_affect_the_next_instance() {
        let wasm = include_bytes!("../../../python/examples/governed_outbox.wasm");
        let module = crate::compile(wasm).unwrap();
        assert!(Guest::with_limits(&module, 1, FUEL).is_err());
        let low = Guest::with_limits(&module, MEMORY_BYTES, 1)
            .and_then(|mut guest| guest.entrypoint(None));
        assert!(matches!(low, Err(Error::Budget)));
        assert!(Guest::new(&module).unwrap().entrypoint(None).is_ok());
    }
}
