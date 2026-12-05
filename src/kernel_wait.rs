//! Make the kernel's native wait32 instructions visible to VM shutdown.
//! A stopped secondary can sleep forever on a private kernel word. Wasmtime
//! epochs only interrupt executing Wasm. Route waits through the host so it
//! can notify the actual address while preserving Wasm's atomic wait semantics.

use std::convert::Infallible;
use wasm_encoder::reencode::{Error, Reencode, utils};
use wasm_encoder::{
    CodeSection, EntityType, ImportSection, Instruction, Module, TypeSection, ValType,
};
use wasmparser::{FunctionBody, ImportSectionReader, Parser, TypeSectionReader};
use wasmtime::Result;

#[derive(Default)]
struct KernelWait {
    wait_type: u32,
}

impl Reencode for KernelWait {
    type Error = Infallible;

    fn parse_type_section(
        &mut self,
        types: &mut TypeSection,
        section: TypeSectionReader<'_>,
    ) -> Result<(), Error<Infallible>> {
        for group in section {
            let group = group?;
            self.wait_type += group.types().len() as u32;
            self.parse_recursive_type_group(types.ty(), group)?;
        }
        types.ty().function(
            [ValType::I32, ValType::I32, ValType::I64, ValType::I64],
            [ValType::I32],
        );
        Ok(())
    }

    fn parse_import_section(
        &mut self,
        imports: &mut ImportSection,
        section: ImportSectionReader<'_>,
    ) -> Result<(), Error<Infallible>> {
        imports.import(
            "unkernel_rs",
            "atomic_wait32",
            EntityType::Function(self.wait_type),
        );
        utils::parse_import_section(self, imports, section)
    }

    // The added import is function zero. Remap calls, exports, the start
    // function, names and element entries together, leaving table slots intact.
    fn function_index(&mut self, index: u32) -> Result<u32, Error<Infallible>> {
        // An invalid u32::MAX input must stay out of bounds at validation.
        Ok(index.saturating_add(1))
    }

    fn parse_function_body(
        &mut self,
        code: &mut CodeSection,
        body: FunctionBody<'_>,
    ) -> Result<(), Error<Infallible>> {
        let mut func = self.new_function_with_parsed_locals(&body)?;
        let mut ops = body.get_operators_reader()?;
        while !ops.eof() {
            match self.parse_instruction(&mut ops)? {
                Instruction::MemoryAtomicWait32(arg) if arg.memory_index == 0 && arg.align == 2 => {
                    // Keep the offset separate: Wasm effective-address addition
                    // traps on overflow, whereas an inserted i32.add would wrap.
                    func.instruction(&Instruction::I64Const(arg.offset as i64));
                    func.instruction(&Instruction::Call(0));
                }
                op => {
                    func.instruction(&op);
                }
            }
        }
        code.function(&func);
        Ok(())
    }
}

pub(crate) fn interruptible_kernel(wasm: &[u8]) -> Result<Vec<u8>> {
    let mut module = Module::new();
    KernelWait::default().parse_core_module(&mut module, Parser::new(0), wasm)?;
    Ok(module.finish())
}
