//! Combined PyO3 extension for the single `tn-proto` wheel.

mod policy;

use pyo3::prelude::*;
use pyo3::types::PyModule;

// Only Rust allocations in this extension use mimalloc. Python owns its heap.
#[cfg(all(windows, target_arch = "x86_64"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[pymodule]
#[pyo3(name = "_native")]
fn native(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<policy::PolicyEvaluator>()?;
    let governed = PyModule::new(py, "governed")?;
    tn_core_py::governed::populate(py, &governed)?;
    m.add_submodule(&governed)?;

    let btn = PyModule::new(py, "btn")?;
    tn_btn_py::populate(&btn)?;
    m.add_submodule(&btn)?;

    // hibe submodule: BBG HIBE cipher core (cipher: hibe groups)
    let hibe = PyModule::new(py, "hibe")?;
    tn_hibe_py::populate(&hibe)?;
    m.add_submodule(&hibe)?;

    let modules = py.import("sys")?.getattr("modules")?;
    modules.set_item("tn._native.governed", &governed)?;
    modules.set_item("tn._native.btn", &btn)?;
    modules.set_item("tn._native.hibe", &hibe)?;
    Ok(())
}
