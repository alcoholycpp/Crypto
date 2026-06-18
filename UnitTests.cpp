#include <iostream>
#include <iomanip>
#include <random>


void PrintBuff(uint8_t* state, int size, int column);


#include "AES.h"
void TestAES();



int main(){
    
    TestAES();
    
}



void PrintBuff(uint8_t* state, int size, int column=4){
    for (int i = 0; i < size; i++){
        std::cout << std::hex << (int)state[i] << std::dec << " " << (((i+1)%column) ? "" : "\n"); 
    }
    std::cout << "\n";
}

void TestAES(){
    
    std::cout << "=============================AES TEST=============================\n";

    srand(time(0));
    uint8_t state[16] = {
        0x67, 0x67, 0x67, 0x67,
        0x67, 0x67, 0x67, 0x67,
        0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42
    };
    uint8_t keyRound[16] = {
        0x67, 0x67, 0x67, 0x67,
        0x00, 0x00, 0x00, 0x00,
        0xaa, 0xaa, 0xaa, 0xaa,
        0x77, 0x77, 0x77, 0x77
    };

    uint8_t state1[16], state2[16];
    for (int i = 0; i<16; i++){
        state1[i] = state[i];
        state2[i] = state[i];
    }  

    std::cout << "Manual Implementation Single Round\n\n";
    PrintBuff(state1, 16);
    SingleRoundAES(state1, keyRound);
    PrintBuff(state1, 16);
    

    std::cout << "Hardware Implementation Single Round\n\n";
    PrintBuff(state2, 16);
    SingleInstructionRoundAES(state2, keyRound);
    PrintBuff(state2, 16);


}




