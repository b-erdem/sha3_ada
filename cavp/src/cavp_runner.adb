--  CAVP cross-validation harness for sha3_ada.
--
--  Reads NIST CAVP `.rsp` files (ShortMsg, LongMsg, VariableOut) and
--  drives this implementation against each Len/Msg/{MD,Output} triple
--  found, reporting pass/fail per vector.
--
--  Vector file format (informally):
--
--      [L = 256]              -- output length in bits, optional header
--
--      Len = 0                -- input length in bits
--      Msg = 00               -- input message in hex; '00' means empty
--      MD = a7ffc6f8...       -- expected digest in hex (or 'Output =')
--
--  Usage:
--
--      cavp_runner <algorithm> <path-to-rsp>
--
--  where <algorithm> is one of: sha3_256, sha3_512, shake128, shake256.

with Ada.Command_Line;
with Ada.Text_IO;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Interfaces;
with SHA3;

procedure Cavp_Runner is

   use Ada.Text_IO;
   use Ada.Strings.Unbounded;
   use type Interfaces.Unsigned_8;

   subtype U8 is Interfaces.Unsigned_8;
   type Byte_Array is array (Natural range <>) of U8;

   function Hex_Char_Value (C : Character) return U8 is
   begin
      case C is
         when '0' .. '9' => return U8 (Character'Pos (C) - Character'Pos ('0'));
         when 'a' .. 'f' => return U8 (Character'Pos (C) - Character'Pos ('a') + 10);
         when 'A' .. 'F' => return U8 (Character'Pos (C) - Character'Pos ('A') + 10);
         when others     => raise Constraint_Error with "non-hex char: '" & C & "'";
      end case;
   end Hex_Char_Value;

   function Hex_Decode (S : String) return Byte_Array is
      Result : Byte_Array (0 .. S'Length / 2 - 1);
   begin
      if S'Length mod 2 /= 0 then
         raise Data_Error with "incomplete hex byte";
      end if;
      for I in Result'Range loop
         Result (I) := 16 * Hex_Char_Value (S (S'First + 2 * I))
                          + Hex_Char_Value (S (S'First + 2 * I + 1));
      end loop;
      return Result;
   end Hex_Decode;

   function Hex_Encode (B : Byte_Array) return String is
      Hex_Chars : constant String := "0123456789abcdef";
      Result    : String (1 .. 2 * B'Length);
   begin
      for I in B'Range loop
         Result (1 + 2 * (I - B'First)) :=
           Hex_Chars (1 + Integer (B (I) / 16));
         Result (2 + 2 * (I - B'First)) :=
           Hex_Chars (1 + Integer (B (I) mod 16));
      end loop;
      return Result;
   end Hex_Encode;

   procedure Equals_Sign_Split
     (Line  : String;
      Key   : out Unbounded_String;
      Value : out Unbounded_String)
   is
      Eq : constant Natural := Ada.Strings.Fixed.Index (Line, "=");
   begin
      if Eq = 0 then
         Key   := Null_Unbounded_String;
         Value := Null_Unbounded_String;
         return;
      end if;
      Key := To_Unbounded_String
        (Ada.Strings.Fixed.Trim
          (Line (Line'First .. Eq - 1), Ada.Strings.Both));
      Value := To_Unbounded_String
        (Ada.Strings.Fixed.Trim
          (Line (Eq + 1 .. Line'Last), Ada.Strings.Both));
   end Equals_Sign_Split;

   --  Run one vector against the chosen algorithm. Returns True on
   --  match. The reader checks declared lengths before calling.
   function Run_Vector
     (Algo         : String;
      Msg          : Byte_Array;
      Expected     : Byte_Array) return Boolean
   is
      Sha3_Msg : SHA3.Byte_Array (Msg'Range);
      Got_32   : SHA3.Byte_Array_32;
      Got_64   : SHA3.Byte_Array_64;
      Got_Var  : SHA3.Byte_Array (Expected'Range);
   begin
      for I in Msg'Range loop
         Sha3_Msg (I) := SHA3.U8 (Msg (I));
      end loop;
      if Algo = "sha3_256" then
         SHA3.SHA3_256 (Sha3_Msg, Got_32);
         if Expected'Length /= 32 then return False; end if;
         for I in Expected'Range loop
            if U8 (Got_32 (I)) /= Expected (I) then return False; end if;
         end loop;
         return True;
      elsif Algo = "sha3_512" then
         SHA3.SHA3_512 (Sha3_Msg, Got_64);
         if Expected'Length /= 64 then return False; end if;
         for I in Expected'Range loop
            if U8 (Got_64 (I)) /= Expected (I) then return False; end if;
         end loop;
         return True;
      elsif Algo = "shake128" then
         SHA3.SHAKE128 (Sha3_Msg, Got_Var);
         for I in Expected'Range loop
            if U8 (Got_Var (I)) /= Expected (I) then return False; end if;
         end loop;
         return True;
      elsif Algo = "shake256" then
         SHA3.SHAKE256 (Sha3_Msg, Got_Var);
         for I in Expected'Range loop
            if U8 (Got_Var (I)) /= Expected (I) then return False; end if;
         end loop;
         return True;
      else
         raise Constraint_Error with "unknown algorithm: " & Algo;
      end if;
   end Run_Vector;

   procedure Process_File (Algo : String; Path : String) is
      F : File_Type;
      --  A negative length means that this field has not been supplied.
      Header_Input, Header_Output : Integer := -1;
      Input_Bits, Output_Bits : Integer := -1;
      Msg : Unbounded_String;
      Have_Msg, Have_Count : Boolean := False;
      Pass, Fail : Natural := 0;

      function Pending return Boolean is
        (Have_Msg or Have_Count or Input_Bits >= 0 or Output_Bits >= 0);

      procedure Check_Record (Value : String) is
         Bits : constant Integer := (if Input_Bits >= 0 then Input_Bits else Header_Input);
         Out_Bits : constant Integer := (if Output_Bits >= 0 then Output_Bits else Header_Output);
      begin
         if not Have_Msg or else Bits < 0 or else Bits mod 8 /= 0 then
            raise Data_Error with "missing message or invalid input length";
         end if;
         if Bits = 0 then
            if Length (Msg) /= 0 and then To_String (Msg) /= "00" then
               raise Data_Error with "invalid empty message";
            end if;
         elsif Length (Msg) /= Bits / 4 then
            raise Data_Error with "message length disagrees with Len";
         end if;
         if ((Header_Input >= 0 or else Value'Length = 0) and then Out_Bits < 0)
           or else (Out_Bits >= 0 and then (Out_Bits mod 8 /= 0 or else Value'Length /= Out_Bits / 4))
         then
            raise Data_Error with "invalid or missing output length";
         end if;
         declare
            Message : constant Byte_Array :=
              (if Bits = 0 then Byte_Array'(1 .. 0 => 0) else Hex_Decode (To_String (Msg)));
            Expected : constant Byte_Array := Hex_Decode (Value);
         begin
            if Run_Vector (Algo, Message, Expected) then
               Pass := Pass + 1;
            else
               Fail := Fail + 1;
               Put_Line ("FAIL Len=" & Natural'Image (Bits) & " expected=" & Hex_Encode (Expected));
            end if;
         end;
         Have_Msg := False;
         Have_Count := False;
         Input_Bits := -1;
         Output_Bits := -1;
      end Check_Record;
   begin
      Open (F, In_File, Path);
      while not End_Of_File (F) loop
         declare
            Raw   : constant String := Get_Line (F);
            --  Upstream NIST archives ship CRLF line endings; Get_Line
            --  strips the LF but leaves the CR, which would poison
            --  Natural'Value and hex decoding. Strip it here.
            Line  : constant String :=
              (if Raw'Length > 0
                 and then Raw (Raw'Last) = ASCII.CR
               then Raw (Raw'First .. Raw'Last - 1)
               else Raw);
            Key   : Unbounded_String;
            Value : Unbounded_String;
         begin
            if Line'Length = 0 or else Line (Line'First) = '#' then
               null;  --  skip blanks and comments
            elsif Line (Line'First) = '[' then
               if Pending or else Line (Line'Last) /= ']' then
                  raise Data_Error with "invalid header or incomplete preceding vector";
               end if;
               Equals_Sign_Split (Line (Line'First + 1 .. Line'Last - 1), Key, Value);
               if Key = "Input Length" then
                  Header_Input := Natural'Value (To_String (Value));
               elsif Key = "L" or else Key = "Outputlen" then
                  Header_Output := Natural'Value (To_String (Value));
               end if;
            else
               Equals_Sign_Split (Line, Key, Value);
               if Key = "COUNT" and then not Pending then
                  Have_Count := True;
               elsif Key = "Len" and then Input_Bits < 0 and then not Have_Msg then
                  Input_Bits := Natural'Value (To_String (Value));
               elsif Key = "Msg" and then not Have_Msg then
                  Msg := Value;
                  Have_Msg := True;
               elsif Key = "Outputlen" and then Output_Bits < 0 then
                  Output_Bits := Natural'Value (To_String (Value));
               elsif (Key = "MD" and then (Algo = "sha3_256" or else Algo = "sha3_512"))
                 or else (Key = "Output" and then (Algo = "shake128" or else Algo = "shake256"))
               then
                  Check_Record (To_String (Value));
               else
                  raise Data_Error with "unexpected or duplicate response field: " & To_String (Key);
               end if;
            end if;
         end;
      end loop;
      Close (F);
      Put_Line (Path & ": pass=" & Natural'Image (Pass)
                & " fail=" & Natural'Image (Fail));
      if Pending then
         raise Data_Error with "incomplete final vector";
      end if;
      if Pass + Fail = 0 then
         raise Data_Error with "no test vectors read";
      end if;
      if Fail > 0 then
         Ada.Command_Line.Set_Exit_Status (1);
      end if;
   end Process_File;

begin
   if Ada.Command_Line.Argument_Count /= 2 then
      Put_Line (Standard_Error,
        "Usage: cavp_runner <sha3_256|sha3_512|shake128|shake256> <path.rsp>");
      Ada.Command_Line.Set_Exit_Status (2);
      return;
   end if;
   Process_File
     (Algo => Ada.Command_Line.Argument (1),
      Path => Ada.Command_Line.Argument (2));
end Cavp_Runner;
